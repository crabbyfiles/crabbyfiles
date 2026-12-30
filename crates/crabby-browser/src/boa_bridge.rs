//! Boa JS bridge (feature `boa-js`, off by default).
//!
//! Boa 0.22.0 pure-Rust ECMAScript (Unlicense OR MIT). Audit:
//! DEPS_AUDIT.md. Page wiring (2026-12-26): scripts run in Boa
//! against the arena/index DOM ([`crate::dom_arena`]). JS element
//! wrappers hold only a numeric arena id — no Rust pointers in
//! the GC heap, so Boa tracing never sees DOM cycles. Host state
//! lives in a thread-local the native `__cb_*` functions borrow;
//! the JS prelude builds `window`/`document`/Element/Web APIs on
//! top. Layout APIs read real border-box rects from the engine
//! layout (1280x800 viewport, relaid out after DOM mutation).
//! The Boa context is retained after load
//! ([`boa_retained_dispatch`]/[`boa_retained_pump`]/
//! [`boa_retained_eval`]) so shell input and timers keep
//! reaching page listeners. Honest limits: no MSE/video
//! decoders, fetch is synchronous under a Promise, retained
//! timers drain in capped rounds rather than on a live clock,
//! inline-element rects fall back to zeros.

use crate::dom_arena::{ArenaDom, NodeId};
use crate::engine::{Document, Node};
use std::cell::RefCell;
use std::collections::HashMap;

#[derive(Default, Clone, Debug)]
pub struct BoaPageReport {
    pub ran: usize,
    pub failed: usize,
    pub skipped: usize,
    pub console: Vec<String>,
    pub errors: Vec<String>,
    pub listeners: usize,
    pub navigation: Option<String>,
}

pub struct PageState {
    /// Border-box rects by DOM path from the last layout.
    pub layout_rects: HashMap<Vec<usize>, crate::engine::ElementRect>,
    /// DOM mutated since `layout_rects` was computed; the
    /// next rect read relayouts from `layout_doc`.
    pub layout_dirty: bool,
    /// Document shell (stylesheets etc.) for relayout; root
    /// is replaced from the arena before each relayout.
    pub layout_doc: Option<Document>,
    /// Unguessable driver-global suffix for this page realm.
    pub driver_token: String,
    pub dom: ArenaDom,
    pub url: String,
    pub console: Vec<String>,
    pub storage: HashMap<String, String>,
    pub session_storage: HashMap<String, String>,
    /// Running key+value byte totals for the two maps, so
    /// the quota check on each set is O(1) instead of a
    /// rescan (quadratic fill) -- and so there is a quota
    /// at all on this path, matching the own-JS storage.
    pub storage_bytes: usize,
    pub session_storage_bytes: usize,
    pub navigation: Option<String>,
    pub cookie: String,
    pub csp: crate::web_security::CspSet,
    pub base_url: String,
    pub referrer_policy: crate::transport_security::ReferrerPolicy,
}

thread_local! {
    pub static PAGE: RefCell<Option<PageState>> = const { RefCell::new(None) };
    /// Retained Boa context for the current page, kept after
    /// load so dispatch/pump/eval reach live listeners and
    /// globals. Replaced on the next page load. One page per
    /// thread, matching the PAGE model.
    #[cfg(feature = "boa-js")]
    static RETAINED: RefCell<Option<boa_engine::Context>> = const { RefCell::new(None) };
}

/// Layout `doc` at the Boa viewport and index rects by path.
fn compute_layout_rects(doc: &Document) -> HashMap<Vec<usize>, crate::engine::ElementRect> {
    let layout = crate::engine::layout_document_viewport(
        doc,
        1280.0,
        800.0,
        1.0,
        &crate::engine::approx_measure,
        &crate::engine::FormState::default(),
    );
    layout.element_rects.into_iter().collect()
}

/// Write arena state back into `doc` (root/title/styles).
fn sync_page_to_doc(doc: &mut Document) {
    PAGE.with(|p| {
        if let Some(state) = p.borrow().as_ref() {
            doc.root = state.dom.to_element();
            let title = state.dom.title();
            if !title.is_empty() {
                doc.title = title;
            }
        }
    });
    doc.refresh_inline_stylesheets();
    doc.image_count = doc.root.count_tag("img");
}

/// Whether a retained Boa page realm is alive on this thread.
#[cfg(feature = "boa-js")]
pub fn boa_retained_alive() -> bool {
    RETAINED.with(|r| r.borrow().is_some())
}
#[cfg(not(feature = "boa-js"))]
pub fn boa_retained_alive() -> bool {
    false
}

/// Drop the retained Boa realm (navigation/clear-data).
pub fn boa_retained_drop() {
    #[cfg(feature = "boa-js")]
    RETAINED.with(|r| *r.borrow_mut() = None);
    PAGE.with(|p| *p.borrow_mut() = None);
}

/// Evaluate `source` in the retained page realm, run jobs,
/// and sync DOM mutations back into `doc`.
#[cfg(feature = "boa-js")]
pub fn boa_retained_eval(doc: &mut Document, source: &str) -> Result<String, String> {
    use boa_engine::Source;
    if source.len() > 1_000_000 {
        return Err("script too large".to_string());
    }
    let out = RETAINED.with(|r| {
        let mut slot = r.borrow_mut();
        let ctx = slot.as_mut().ok_or("no retained Boa page")?;
        let v = ctx
            .eval(Source::from_bytes(source))
            .map_err(|e| e.to_string())?;
        let _ = ctx.run_jobs();
        Ok::<String, String>(v.display().to_string())
    })?;
    sync_page_to_doc(doc);
    Ok(out)
}
#[cfg(not(feature = "boa-js"))]
pub fn boa_retained_eval(_doc: &mut Document, _source: &str) -> Result<String, String> {
    Err("boa-js feature not enabled".to_string())
}

/// Dispatch a bubbling event of `event_type` to the element
/// at DOM `path` in the retained realm; syncs mutations back.
/// Returns false when no retained page / no such element.
#[cfg(feature = "boa-js")]
pub fn boa_retained_dispatch(doc: &mut Document, path: &[usize], event_type: &str) -> bool {
    let Some(id) = with_page(|p| p.dom.id_at_path(path)).flatten() else {
        return false;
    };
    let safe_type: String = event_type
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if safe_type.is_empty() {
        return false;
    }
    let token = with_page(|p| p.driver_token.clone()).unwrap_or_default();
    let code = driver_call(
        &token,
        &format!("dispatch_by_id({}, '{}')", id.0, safe_type),
    );
    boa_retained_eval(doc, &code).is_ok()
}
#[cfg(not(feature = "boa-js"))]
pub fn boa_retained_dispatch(_doc: &mut Document, _path: &[usize], _event_type: &str) -> bool {
    false
}

/// Pump retained timers/jobs (capped drain rounds in the
/// prelude) and sync mutations back into `doc`.
#[cfg(feature = "boa-js")]
pub fn boa_retained_pump(doc: &mut Document) -> bool {
    if !boa_retained_alive() {
        return false;
    }
    let token = with_page(|p| p.driver_token.clone()).unwrap_or_default();
    boa_retained_eval(doc, &driver_call(&token, "drain_timers();")).is_ok()
}
#[cfg(not(feature = "boa-js"))]
pub fn boa_retained_pump(_doc: &mut Document) -> bool {
    false
}

pub fn with_page<R>(f: impl FnOnce(&mut PageState) -> R) -> Option<R> {
    PAGE.with(|p| p.borrow_mut().as_mut().map(f))
}

/// CSP `unsafe-eval` enforcement inside Boa itself: the
/// HostEnsureCanCompileStrings hook covers eval, the
/// Function constructor, and async/generator constructors,
/// which a JS-level global shim cannot reach.
#[cfg(feature = "boa-js")]
struct CspHooks {
    allows_eval: bool,
}
#[cfg(feature = "boa-js")]
impl boa_engine::context::HostHooks for CspHooks {
    fn ensure_can_compile_strings(
        &self,
        _realm: boa_engine::realm::Realm,
        _parameters: &[boa_engine::JsString],
        _body: &boa_engine::JsString,
        _direct: bool,
        _context: &mut boa_engine::Context,
    ) -> boa_engine::JsResult<()> {
        if self.allows_eval {
            Ok(())
        } else {
            Err(boa_engine::JsNativeError::eval()
                .with_message("Content Security Policy blocked eval/Function")
                .into())
        }
    }
}

/// Random per-page driver token (host fns the Rust driver
/// calls live under `__cb_<token>` so page code cannot
/// drain the dynamic-script queue or re-fire load).
fn driver_token() -> String {
    let mut buf = [0u8; 16];
    use std::io::Read as _;
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .is_err()
    {
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
            ^ (std::process::id() as u128) << 64;
        buf = n.to_le_bytes();
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

fn driver_call(token: &str, expr: &str) -> String {
    format!("__cb_{token}.{expr}")
}

#[cfg(feature = "boa-js")]
pub fn eval_isolated(source: &str) -> Result<String, String> {
    use boa_engine::{module::IdleModuleLoader, Context, Source};
    if source.len() > 1_000_000 {
        return Err("script too large".to_string());
    }
    // IdleModuleLoader: Boa's default SimpleModuleLoader
    // resolves import() against the process CWD and reads
    // local files — never acceptable for page/isolated code.
    let mut ctx = Context::builder()
        .module_loader(std::rc::Rc::new(IdleModuleLoader))
        .build()
        .map_err(|e| e.to_string())?;
    ctx.runtime_limits_mut()
        .set_loop_iteration_limit(50_000_000);
    match ctx.eval(Source::from_bytes(source)) {
        Ok(v) => Ok(v.display().to_string()),
        Err(e) => Err(e.to_string()),
    }
}

#[cfg(not(feature = "boa-js"))]
pub fn eval_isolated(_source: &str) -> Result<String, String> {
    Err("boa-js feature not enabled".to_string())
}

/// Collect (src, code, type, nonce, integrity) in doc order.
fn collect_scripts(
    el: &crate::engine::Element,
    out: &mut Vec<(
        Option<String>,
        String,
        String,
        Option<String>,
        Option<String>,
    )>,
) {
    if el.tag == "script" {
        out.push((
            el.attr("src").map(|s| s.to_string()),
            el.text_content(),
            el.attr("type").unwrap_or("").trim().to_ascii_lowercase(),
            el.attr("nonce").map(|s| s.to_string()),
            el.attr("integrity").map(|s| s.to_string()),
        ));
    }
    for child in &el.children {
        if let Node::Element(c) = child {
            collect_scripts(c, out);
        }
    }
}

#[cfg(not(feature = "boa-js"))]
pub fn run_page_scripts_boa(_doc: &mut Document) -> BoaPageReport {
    BoaPageReport {
        errors: vec!["boa-js feature not enabled".into()],
        ..Default::default()
    }
}

#[cfg(feature = "boa-js")]
pub fn run_page_scripts_boa(doc: &mut Document) -> BoaPageReport {
    use boa_engine::{module::IdleModuleLoader, Context, Source};
    let mut scripts = Vec::new();
    collect_scripts(&doc.root.clone(), &mut scripts);
    let mut report = BoaPageReport::default();
    let token = driver_token();
    PAGE.with(|p| {
        *p.borrow_mut() = Some(PageState {
            layout_rects: compute_layout_rects(doc),
            layout_dirty: false,
            layout_doc: Some(doc.clone()),
            driver_token: token.clone(),
            dom: ArenaDom::from_element(&doc.root),
            url: doc.source_url.clone(),
            console: Vec::new(),
            storage: HashMap::new(),
            session_storage: HashMap::new(),
            storage_bytes: 0,
            session_storage_bytes: 0,
            navigation: None,
            cookie: String::new(),
            csp: doc.csp.clone(),
            base_url: doc.base_url.clone(),
            referrer_policy: doc.referrer_policy,
        })
    });
    let mut ctx = match Context::builder()
        .module_loader(std::rc::Rc::new(IdleModuleLoader))
        .host_hooks(std::rc::Rc::new(CspHooks {
            allows_eval: doc.csp.allows_eval(),
        }))
        .build()
    {
        Ok(ctx) => ctx,
        Err(e) => {
            report.errors.push(format!("boa context: {e}"));
            return report;
        }
    };
    ctx.runtime_limits_mut()
        .set_loop_iteration_limit(200_000_000);
    if let Err(e) = host::register(&mut ctx) {
        report.errors.push(format!("boa host register: {e}"));
        return report;
    }
    let prelude = prelude_js(&doc.source_url, doc.csp.allows_eval(), &token);
    if let Err(e) = ctx.eval(Source::from_bytes(prelude.as_str())) {
        report.errors.push(format!("boa prelude: {e}"));
        return report;
    }
    for (src, code, type_attr, nonce, integrity) in &scripts {
        let is_module = type_attr == "module";
        match type_attr.as_str() {
            ""
            | "text/javascript"
            | "application/javascript"
            | "text/ecmascript"
            | "application/ecmascript"
            | "module" => {}
            _ => {
                report.skipped += 1;
                continue;
            }
        }
        if !doc.csp.scripts_allowed() {
            report.skipped += 1;
            continue;
        }
        if doc.subresource_budget_exceeded() {
            report.skipped += 1;
            report
                .errors
                .push("script skipped: subresource time budget exceeded".into());
            continue;
        }
        let code = match src {
            Some(src) => {
                match fetch_script_code(doc, src, nonce.as_deref(), integrity.as_deref()) {
                    Ok(code) => code,
                    Err(e) => {
                        report.skipped += 1;
                        report.errors.push(e);
                        continue;
                    }
                }
            }
            None => {
                if !doc.csp.allows_inline(
                    crate::web_security::ResourceKind::ScriptElem,
                    nonce.as_deref(),
                    code,
                ) {
                    report.skipped += 1;
                    continue;
                }
                code.clone()
            }
        };
        if code.trim().is_empty() || code.len() > 4_500_000 {
            continue;
        }
        let code = if is_module {
            crate::boa_bridge::transform_module(&code)
        } else {
            code
        };
        let label = src
            .clone()
            .unwrap_or_else(|| format!("inline#{}", report.ran + report.failed));
        if std::env::var_os("CRABBY_BROWSER_DEBUG_SCRIPTS").is_some() {
            eprintln!("[boa] script {} ({} bytes)", label, code.len());
        }
        match ctx.eval(Source::from_bytes(code.as_str())) {
            Ok(_) => report.ran += 1,
            Err(e) => {
                report.failed += 1;
                if report.errors.len() < 20 {
                    report.errors.push(format!("{label}: {e}"));
                }
            }
        }
        let _ = ctx.run_jobs();
        drain_dynamic(&mut ctx, doc, &mut report, &token);
    }
    // Fire DOMContentLoaded/load + drain timers (capped in prelude).
    let _ = ctx.eval(Source::from_bytes(
        driver_call(&token, "fire_load();").as_str(),
    ));
    let _ = ctx.eval(Source::from_bytes(
        driver_call(&token, "drain_timers();").as_str(),
    ));
    drain_dynamic(&mut ctx, doc, &mut report, &token);
    let _ = ctx.eval(Source::from_bytes(
        driver_call(&token, "drain_timers();").as_str(),
    ));
    let _ = ctx.run_jobs();
    if let Ok(v) = ctx.eval(Source::from_bytes(
        driver_call(&token, "listener_count()").as_str(),
    )) {
        report.listeners = v.as_number().unwrap_or(0.0) as usize;
    }
    PAGE.with(|p| {
        if let Some(state) = p.borrow().as_ref() {
            report.console = state.console.clone();
            report.navigation = state.navigation.clone();
        }
    });
    sync_page_to_doc(doc);
    // Retain the realm: listeners/globals stay live for
    // shell dispatch and timer pumps after load.
    RETAINED.with(|r| *r.borrow_mut() = Some(ctx));
    doc.notes.retain(|n| !n.contains("script(s)"));
    doc.notes.insert(
        0,
        format!(
            "{} script(s) ran in Boa (pure-Rust JS) on arena DOM, {} failed, {} skipped",
            report.ran, report.failed, report.skipped
        ),
    );
    if !report.errors.is_empty() {
        doc.notes.insert(
            1,
            format!(
                "Boa script errors (first {}): {}",
                report.errors.len().min(3),
                report
                    .errors
                    .iter()
                    .take(3)
                    .map(|e| e.chars().take(220).collect::<String>())
                    .collect::<Vec<_>>()
                    .join(" | ")
            ),
        );
    }
    report
}

/// Minimal module transform: Boa has no module loader here.
/// Static imports of relative/absolute URLs are dropped with
/// their bindings stubbed by the prelude globals where possible;
/// `export` keywords are stripped so the body still executes.
/// Honest limit: real ESM graph semantics are not claimed.
pub fn transform_module(code: &str) -> String {
    let mut out = String::with_capacity(code.len());
    for line in code.lines() {
        let t = line.trim_start();
        if t.starts_with("import ")
            || t.starts_with("import{")
            || t.starts_with("import(") && t.ends_with(';')
        {
            continue;
        }
        if let Some(rest) = t.strip_prefix("export default ") {
            out.push_str(rest);
        } else if let Some(rest) = t.strip_prefix("export ") {
            if rest.starts_with('{') {
                continue;
            }
            out.push_str(rest);
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    out
}

/// Fetch an external script through the full gate, shared by
/// static and dynamic scripts: HSTS upgrade, CSP script-src
/// (initial URL and redirect final URL), referrer policy,
/// nosniff, COEP/CORP embedding, SRI, truncation/oversize.
/// Err is the refusal reason; nothing executes on Err.
#[cfg(feature = "boa-js")]
fn fetch_script_code(
    doc: &Document,
    src: &str,
    nonce: Option<&str>,
    integrity: Option<&str>,
) -> Result<String, String> {
    if doc.subresource_budget_exceeded() {
        return Err(format!("script {src}: subresource time budget exceeded"));
    }
    let url = crate::engine::resolve_url(&doc.base_url, src)
        .ok_or_else(|| format!("script src {src} not loadable"))?;
    let url = crate::engine::hsts_upgraded_url(&url);
    let url = doc.csp.check_load(
        crate::web_security::ResourceKind::ScriptElem,
        &doc.source_url,
        &url,
        nonce,
    )?;
    let f =
        crate::engine::fetch_subresource_with_referrer(&url, &doc.source_url, doc.referrer_policy)
            .map_err(|e| format!("script {url}: {e:?}"))?;
    // Redirects re-face CSP: a 'self' script 302ing to a
    // third party must not execute.
    if f.final_url != url {
        doc.csp.check_load(
            crate::web_security::ResourceKind::ScriptElem,
            &doc.source_url,
            &f.final_url,
            nonce,
        )?;
    }
    if let Some(reason) = crate::transport_security::nosniff_block(
        &f.headers,
        crate::transport_security::NosniffKind::Script,
    ) {
        return Err(format!("script {url}: {reason}"));
    }
    if let Some(reason) = doc.embedding_block_for(
        &f.final_url,
        &f.headers,
        crate::transport_security::EmbedMode::NoCors,
    ) {
        return Err(format!("script {url}: {reason}"));
    }
    if let Some(integrity) = integrity {
        crate::web_security::verify_integrity(integrity, &f.bytes)
            .map_err(|e| format!("script {url}: {e}"))?;
    }
    if f.bytes.len() <= 4_500_000 && !f.body_truncated {
        Ok(String::from_utf8_lossy(&f.bytes).into_owned())
    } else if f.body.len() <= 4_500_000 && !f.body_truncated {
        Ok(f.body)
    } else {
        Err(format!("script {url}: truncated/oversize"))
    }
}

/// One dynamically-inserted script from the prelude queue.
#[cfg(feature = "boa-js")]
#[derive(Default)]
struct DynamicScript {
    src: String,
    inline: String,
    nonce: String,
    integrity: String,
    type_attr: String,
}

/// Parse the prelude's JSON dynamic-script queue: an array
/// of flat string objects. Structured framing (not
/// delimiters) so inline payloads cannot smuggle entries.
#[cfg(feature = "boa-js")]
fn parse_dynamic_queue(raw: &str) -> Vec<DynamicScript> {
    fn parse_string(chars: &mut std::iter::Peekable<std::str::Chars>) -> Option<String> {
        if chars.next()? != '"' {
            return None;
        }
        let mut out = String::new();
        loop {
            match chars.next()? {
                '"' => return Some(out),
                '\\' => match chars.next()? {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'b' => out.push('\u{8}'),
                    'f' => out.push('\u{c}'),
                    'u' => {
                        let hex: String = chars.by_ref().take(4).collect();
                        let mut cp = u32::from_str_radix(&hex, 16).ok()?;
                        if (0xD800..0xDC00).contains(&cp) {
                            // Surrogate pair.
                            if chars.next()? == '\\' && chars.next()? == 'u' {
                                let hex2: String = chars.by_ref().take(4).collect();
                                let lo = u32::from_str_radix(&hex2, 16).ok()?;
                                cp = 0x10000 + ((cp - 0xD800) << 10) + (lo.wrapping_sub(0xDC00));
                            }
                        }
                        out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                    }
                    _ => return None,
                },
                c => out.push(c),
            }
        }
    }
    let mut chars = raw.chars().peekable();
    let mut out = Vec::new();
    let mut skip_ws = |chars: &mut std::iter::Peekable<std::str::Chars>| {
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            chars.next();
        }
    };
    skip_ws(&mut chars);
    if chars.next() != Some('[') {
        return out;
    }
    loop {
        skip_ws(&mut chars);
        match chars.peek() {
            Some(']') => break,
            Some(',') => {
                chars.next();
                continue;
            }
            Some('{') => {
                chars.next();
            }
            _ => break,
        }
        let mut entry = DynamicScript::default();
        loop {
            skip_ws(&mut chars);
            match chars.peek() {
                Some('}') => {
                    chars.next();
                    break;
                }
                Some(',') => {
                    chars.next();
                    continue;
                }
                _ => {}
            }
            let Some(key) = parse_string(&mut chars) else {
                break;
            };
            skip_ws(&mut chars);
            if chars.next() != Some(':') {
                break;
            }
            skip_ws(&mut chars);
            let Some(value) = parse_string(&mut chars) else {
                break;
            };
            match key.as_str() {
                "src" => entry.src = value,
                "inline" => entry.inline = value,
                "nonce" => entry.nonce = value,
                "integrity" => entry.integrity = value,
                "type" => entry.type_attr = value,
                _ => {}
            }
        }
        out.push(entry);
        if out.len() > 1024 {
            break;
        }
    }
    out
}

#[cfg(feature = "boa-js")]
fn drain_dynamic(
    ctx: &mut boa_engine::Context,
    doc: &Document,
    report: &mut BoaPageReport,
    token: &str,
) {
    use boa_engine::Source;
    for _ in 0..64 {
        let call = driver_call(token, "take_dynamic_scripts()");
        let Ok(v) = ctx.eval(Source::from_bytes(call.as_str())) else {
            return;
        };
        let raw = v
            .to_string(ctx)
            .map(|j| j.to_std_string_lossy())
            .unwrap_or_default();
        let entries = parse_dynamic_queue(&raw);
        if entries.is_empty() {
            return;
        }
        for entry in entries {
            // Dynamic scripts face the identical gates as
            // static ones: type, sandbox, CSP (nonce carried
            // through), nosniff/COEP/SRI/redirect re-check
            // via fetch_script_code, inline nonce/hash.
            match entry.type_attr.as_str() {
                ""
                | "text/javascript"
                | "application/javascript"
                | "text/ecmascript"
                | "application/ecmascript"
                | "module" => {}
                _ => {
                    report.skipped += 1;
                    continue;
                }
            }
            if !doc.csp.scripts_allowed() {
                report.skipped += 1;
                continue;
            }
            if doc.subresource_budget_exceeded() {
                report.skipped += 1;
                report
                    .errors
                    .push("dynamic script skipped: subresource time budget exceeded".into());
                continue;
            }
            let nonce = (!entry.nonce.is_empty()).then_some(entry.nonce.as_str());
            let code = if !entry.src.is_empty() {
                let integrity = (!entry.integrity.is_empty()).then_some(entry.integrity.as_str());
                match fetch_script_code(doc, &entry.src, nonce, integrity) {
                    Ok(code) => code,
                    Err(e) => {
                        report.skipped += 1;
                        report.errors.push(e);
                        continue;
                    }
                }
            } else {
                if entry.inline.trim().is_empty() {
                    continue;
                }
                if !doc.csp.allows_inline(
                    crate::web_security::ResourceKind::ScriptElem,
                    nonce,
                    &entry.inline,
                ) {
                    report.skipped += 1;
                    continue;
                }
                entry.inline.clone()
            };
            if code.len() > 4_500_000 {
                report.skipped += 1;
                continue;
            }
            let code = if entry.type_attr == "module" {
                transform_module(&code)
            } else {
                code
            };
            match ctx.eval(Source::from_bytes(code.as_str())) {
                Ok(_) => report.ran += 1,
                Err(e) => {
                    report.failed += 1;
                    if report.errors.len() < 20 {
                        report.errors.push(format!("dynamic: {e}"));
                    }
                }
            }
            let _ = ctx.run_jobs();
        }
    }
}

fn prelude_js(url: &str, allows_eval: bool, token: &str) -> String {
    let url_json = format!("{:?}", url);
    PRELUDE
        .replace("__CB_URL__", &url_json)
        .replace(
            "__CB_ALLOWS_EVAL__",
            if allows_eval { "true" } else { "false" },
        )
        .replace("__CB_TOKEN__", token)
}

const PRELUDE: &str = include_str!("boa_prelude.js");

#[cfg(feature = "boa-js")]
mod host {
    use super::{with_page, NodeId};
    use boa_engine::{js_string, Context, JsResult, JsString, JsValue, NativeFunction};
    fn js(s: String) -> JsValue {
        JsValue::from(JsString::from(s))
    }

    fn s(args: &[JsValue], i: usize, ctx: &mut Context) -> String {
        args.get(i)
            .map(|v| {
                v.to_string(ctx)
                    .map(|j| j.to_std_string_lossy())
                    .unwrap_or_default()
            })
            .unwrap_or_default()
    }
    fn n(args: &[JsValue], i: usize) -> f64 {
        args.get(i).and_then(|v| v.as_number()).unwrap_or(-1.0)
    }
    fn id(args: &[JsValue], i: usize) -> NodeId {
        NodeId(n(args, i).max(0.0) as u32)
    }
    fn ids(list: Vec<NodeId>) -> JsValue {
        js(list
            .iter()
            .map(|i| i.0.to_string())
            .collect::<Vec<_>>()
            .join(","))
    }
    macro_rules! f {
        ($name:literal, $body:expr) => {
            (
                $name,
                $body as fn(&JsValue, &[JsValue], &mut Context) -> JsResult<JsValue>,
            )
        };
    }
    pub fn register(ctx: &mut Context) -> JsResult<()> {
        let fns: &[(
            &str,
            fn(&JsValue, &[JsValue], &mut Context) -> JsResult<JsValue>,
        )] = &[
            f!("__cb_define_custom", |_, a, c| {
                let name = s(a, 0, c);
                with_page(|p| {
                    p.dom.defined_custom_elements.insert(name);
                });
                Ok(JsValue::undefined())
            }),
            f!("__cb_log", |_, a, c| {
                let m = s(a, 0, c);
                with_page(|p| p.console.push(m));
                Ok(JsValue::undefined())
            }),
            f!("__cb_root", |_, _, _| Ok(JsValue::from(
                with_page(|p| p.dom.root.0 as f64).unwrap_or(0.0)
            ))),
            f!("__cb_body", |_, _, _| Ok(JsValue::from(
                with_page(|p| p.dom.body().0 as f64).unwrap_or(0.0)
            ))),
            f!("__cb_head", |_, _, _| Ok(JsValue::from(
                with_page(|p| p.dom.head().map(|i| i.0 as f64).unwrap_or(-1.0)).unwrap_or(-1.0)
            ))),
            f!("__cb_docel", |_, _, _| Ok(JsValue::from(
                with_page(|p| p.dom.document_element().0 as f64).unwrap_or(0.0)
            ))),
            f!("__cb_tag", |_, a, _| Ok(js(with_page(|p| p
                .dom
                .tag(id(a, 0))
                .unwrap_or("")
                .to_string())
            .unwrap_or_default()))),
            f!("__cb_parent", |_, a, _| Ok(JsValue::from(
                with_page(|p| p.dom.parent(id(a, 0)).map(|i| i.0 as f64).unwrap_or(-1.0))
                    .unwrap_or(-1.0)
            ))),
            f!("__cb_children", |_, a, _| Ok(ids(with_page(|p| p
                .dom
                .element_children(id(a, 0)))
            .unwrap_or_default()))),
            f!("__cb_child_nodes", |_, a, _| Ok(ids(with_page(|p| p
                .dom
                .children(id(a, 0)))
            .unwrap_or_default()))),
            f!("__cb_attr", |_, a, c| {
                let name = s(a, 1, c);
                Ok(
                    match with_page(|p| p.dom.attr(id(a, 0), &name).map(|v| v.to_string())) {
                        Some(Some(v)) => js(v),
                        _ => JsValue::null(),
                    },
                )
            }),
            f!("__cb_set_attr", |_, a, c| {
                let (name, v) = (s(a, 1, c), s(a, 2, c));
                with_page(|p| {
                    p.layout_dirty = true;
                    p.dom.set_attr(id(a, 0), &name, &v)
                });
                Ok(JsValue::undefined())
            }),
            f!("__cb_remove_attr", |_, a, c| {
                let name = s(a, 1, c);
                with_page(|p| {
                    p.layout_dirty = true;
                    p.dom.remove_attr(id(a, 0), &name)
                });
                Ok(JsValue::undefined())
            }),
            f!("__cb_has_attr", |_, a, c| {
                let name = s(a, 1, c);
                Ok(JsValue::from(
                    with_page(|p| p.dom.has_attr(id(a, 0), &name)).unwrap_or(false),
                ))
            }),
            f!("__cb_text", |_, a, _| Ok(js(with_page(|p| p
                .dom
                .text_content(id(a, 0)))
            .unwrap_or_default()))),
            f!("__cb_set_text", |_, a, c| {
                let t = s(a, 1, c);
                with_page(|p| {
                    p.layout_dirty = true;
                    p.dom.set_text_content(id(a, 0), &t)
                });
                Ok(JsValue::undefined())
            }),
            f!("__cb_inner_html", |_, a, _| Ok(js(with_page(|p| p
                .dom
                .inner_html(id(a, 0)))
            .unwrap_or_default()))),
            f!("__cb_set_inner_html", |_, a, c| {
                let h = s(a, 1, c);
                with_page(|p| {
                    p.layout_dirty = true;
                    p.dom.set_inner_html(id(a, 0), &h)
                });
                Ok(JsValue::undefined())
            }),
            f!("__cb_outer_html", |_, a, _| Ok(js(with_page(|p| p
                .dom
                .outer_html(id(a, 0)))
            .unwrap_or_default()))),
            f!("__cb_create", |_, a, c| {
                let tag = s(a, 0, c);
                Ok(JsValue::from(
                    with_page(|p| {
                        p.dom
                            .create_element(&tag)
                            .map(|i| i.0 as f64)
                            .unwrap_or(-1.0)
                    })
                    .unwrap_or(-1.0),
                ))
            }),
            f!("__cb_create_text", |_, a, c| {
                let t = s(a, 0, c);
                Ok(JsValue::from(
                    with_page(|p| p.dom.create_text(&t).map(|i| i.0 as f64).unwrap_or(-1.0))
                        .unwrap_or(-1.0),
                ))
            }),
            f!("__cb_append", |_, a, _| Ok(JsValue::from(
                with_page(|p| {
                    p.layout_dirty = true;
                    p.dom.append_child(id(a, 0), id(a, 1))
                })
                .unwrap_or(false)
            ))),
            f!("__cb_insert_before", |_, a, _| {
                let before = n(a, 2);
                Ok(JsValue::from(
                    with_page(|p| {
                        p.layout_dirty = true;
                        p.dom.insert_before(
                            id(a, 0),
                            id(a, 1),
                            if before < 0.0 {
                                None
                            } else {
                                Some(NodeId(before as u32))
                            },
                        )
                    })
                    .unwrap_or(false),
                ))
            }),
            f!("__cb_remove", |_, a, _| {
                with_page(|p| {
                    p.layout_dirty = true;
                    p.dom.remove(id(a, 0))
                });
                Ok(JsValue::undefined())
            }),
            f!("__cb_rect", |_, a, _| {
                let out = with_page(|p| {
                    if p.layout_dirty {
                        if let Some(mut d) = p.layout_doc.take() {
                            d.root = p.dom.to_element();
                            d.refresh_inline_stylesheets();
                            p.layout_rects = super::compute_layout_rects(&d);
                            p.layout_doc = Some(d);
                        }
                        p.layout_dirty = false;
                    }
                    let path = p.dom.path_of(id(a, 0))?;
                    // Exact block rect, else nearest recorded
                    // ancestor (inline elements share the
                    // containing block box in this slice).
                    let mut cur: &[usize] = &path;
                    loop {
                        if let Some(r) = p.layout_rects.get(cur) {
                            return Some(format!(
                                "{},{},{},{},{},{},{},{}",
                                r.x, r.y, r.w, r.h, r.client_w, r.client_h, r.scroll_w, r.scroll_h
                            ));
                        }
                        if cur.is_empty() {
                            return None;
                        }
                        cur = &cur[..cur.len() - 1];
                    }
                })
                .flatten()
                .unwrap_or_default();
                Ok(js(out))
            }),
            f!("__cb_by_id", |_, a, c| {
                let want = s(a, 0, c);
                Ok(JsValue::from(
                    with_page(|p| {
                        p.dom
                            .get_element_by_id(&want)
                            .map(|i| i.0 as f64)
                            .unwrap_or(-1.0)
                    })
                    .unwrap_or(-1.0),
                ))
            }),
            f!("__cb_query", |_, a, c| {
                let sel = s(a, 1, c);
                Ok(ids(
                    with_page(|p| p.dom.query_selector_all(id(a, 0), &sel)).unwrap_or_default()
                ))
            }),
            f!("__cb_by_tag", |_, a, c| {
                let tag = s(a, 1, c);
                Ok(ids(with_page(|p| {
                    p.dom.get_elements_by_tag(id(a, 0), &tag)
                })
                .unwrap_or_default()))
            }),
            f!("__cb_by_class", |_, a, c| {
                let cl = s(a, 1, c);
                Ok(ids(with_page(|p| {
                    p.dom.get_elements_by_class(id(a, 0), &cl)
                })
                .unwrap_or_default()))
            }),
            f!("__cb_title", |_, _, _| Ok(js(
                with_page(|p| p.dom.title()).unwrap_or_default()
            ))),
            f!("__cb_set_title", |_, a, c| {
                let t = s(a, 0, c);
                with_page(|p| p.dom.set_title(&t));
                Ok(JsValue::undefined())
            }),
            f!("__cb_storage_get", |_, a, c| {
                let (which, k) = (s(a, 0, c), s(a, 1, c));
                Ok(
                    match with_page(|p| {
                        let m = if which == "session" {
                            &p.session_storage
                        } else {
                            &p.storage
                        };
                        m.get(&k).cloned()
                    }) {
                        Some(Some(v)) => js(v),
                        _ => JsValue::null(),
                    },
                )
            }),
            f!("__cb_storage_set", |_, a, c| {
                let (which, k, v) = (s(a, 0, c), s(a, 1, c), s(a, 2, c));
                // Same 5 MiB + entry-count quota as the
                // own-JS Web Storage; false tells the
                // prelude to throw QuotaExceededError.
                let stored = with_page(|p| {
                    let (map, total) = if which == "session" {
                        (&mut p.session_storage, &mut p.session_storage_bytes)
                    } else {
                        (&mut p.storage, &mut p.storage_bytes)
                    };
                    let replaced = map
                        .get(&k)
                        .map(|old| k.len() + old.len())
                        .unwrap_or(0);
                    let projected = *total - replaced + k.len() + v.len();
                    if projected > crate::storage::MAX_STORAGE_BYTES_PER_ORIGIN
                        || (replaced == 0
                            && !map.contains_key(&k)
                            && map.len() >= crate::storage::MAX_STORAGE_ENTRIES_TOTAL)
                    {
                        return false;
                    }
                    map.insert(k, v);
                    *total = projected;
                    true
                })
                .unwrap_or(false);
                Ok(JsValue::from(stored))
            }),
            f!("__cb_storage_remove", |_, a, c| {
                let (which, k) = (s(a, 0, c), s(a, 1, c));
                with_page(|p| {
                    let (map, total) = if which == "session" {
                        (&mut p.session_storage, &mut p.session_storage_bytes)
                    } else {
                        (&mut p.storage, &mut p.storage_bytes)
                    };
                    if let Some(old) = map.remove(&k) {
                        *total = total.saturating_sub(k.len() + old.len());
                    }
                });
                Ok(JsValue::undefined())
            }),
            f!("__cb_storage_clear", |_, a, c| {
                let which = s(a, 0, c);
                with_page(|p| {
                    if which == "session" {
                        p.session_storage.clear();
                        p.session_storage_bytes = 0;
                    } else {
                        p.storage.clear();
                        p.storage_bytes = 0;
                    }
                });
                Ok(JsValue::undefined())
            }),
            f!("__cb_navigate", |_, a, c| {
                let u = s(a, 0, c);
                with_page(|p| p.navigation = Some(u));
                Ok(JsValue::undefined())
            }),
            f!("__cb_cookie_get", |_, _, _| Ok(js(with_page(|p| p
                .cookie
                .clone())
            .unwrap_or_default()))),
            f!("__cb_cookie_set", |_, a, c| {
                let v = s(a, 0, c);
                with_page(|p| p.cookie = v);
                Ok(JsValue::undefined())
            }),
            f!("__cb_kind", |_, a, _| Ok(JsValue::from(
                with_page(|p| p.dom.kind_code(id(a, 0)) as f64).unwrap_or(0.0)
            ))),
            f!("__cb_attrs", |_, a, _| Ok(js(with_page(|p| {
                p.dom
                    .attrs(id(a, 0))
                    .iter()
                    .map(|(k, v)| format!("{k}\u{1}{v}"))
                    .collect::<Vec<_>>()
                    .join("\u{2}")
            })
            .unwrap_or_default()))),
            f!("__cb_clone", |_, a, _| {
                let deep = n(a, 1) != 0.0;
                Ok(JsValue::from(
                    with_page(|p| {
                        p.dom
                            .clone_node(id(a, 0), deep)
                            .map(|i| i.0 as f64)
                            .unwrap_or(-1.0)
                    })
                    .unwrap_or(-1.0),
                ))
            }),
            f!("__cb_create_fragment", |_, _, _| Ok(JsValue::from(
                with_page(|p| { p.dom.create_fragment().map(|i| i.0 as f64).unwrap_or(-1.0) })
                    .unwrap_or(-1.0),
            ))),
            f!("__cb_create_comment", |_, a, c| {
                let t = s(a, 0, c);
                Ok(JsValue::from(
                    with_page(|p| p.dom.create_comment(&t).map(|i| i.0 as f64).unwrap_or(-1.0))
                        .unwrap_or(-1.0),
                ))
            }),
            f!("__cb_is_connected", |_, a, _| Ok(JsValue::from(
                with_page(|p| p.dom.is_connected(id(a, 0))).unwrap_or(false),
            ))),
            f!("__cb_attach_shadow", |_, a, c| {
                let mode = s(a, 1, c);
                Ok(JsValue::from(
                    with_page(|p| {
                        p.dom
                            .attach_shadow(id(a, 0), &mode)
                            .map(|i| i.0 as f64)
                            .unwrap_or(-1.0)
                    })
                    .unwrap_or(-1.0),
                ))
            }),
            f!("__cb_shadow_root", |_, a, _| Ok(JsValue::from(
                with_page(|p| {
                    p.dom
                        .shadow_root(id(a, 0))
                        .map(|i| i.0 as f64)
                        .unwrap_or(-1.0)
                })
                .unwrap_or(-1.0),
            ))),
            f!("__cb_shadow_host", |_, a, _| Ok(JsValue::from(
                with_page(|p| {
                    p.dom
                        .shadow_host(id(a, 0))
                        .map(|i| i.0 as f64)
                        .unwrap_or(-1.0)
                })
                .unwrap_or(-1.0),
            ))),
            f!("__cb_shadow_mode", |_, a, _| Ok(js(with_page(|p| {
                p.dom.shadow_mode(id(a, 0))
            })
            .unwrap_or_default()))),
            f!("__cb_template_content", |_, a, _| Ok(JsValue::from(
                with_page(|p| {
                    p.dom
                        .template_content(id(a, 0))
                        .map(|i| i.0 as f64)
                        .unwrap_or(-1.0)
                })
                .unwrap_or(-1.0),
            ))),
            f!("__cb_assigned_nodes", |_, a, _| Ok(ids(with_page(|p| {
                p.dom.assigned_nodes(id(a, 0))
            })
            .unwrap_or_default()))),
            f!("__cb_matches", |_, a, c| {
                let sel = s(a, 1, c);
                Ok(JsValue::from(
                    with_page(|p| p.dom.matches_simple(id(a, 0), &sel)).unwrap_or(false),
                ))
            }),
            f!("__cb_fetch2", |_, a, c| {
                // method, url, body, headers(k\u1v pairs
                // \u2-joined), content-type, credentials mode.
                let (method, url, body, headers_raw, ctype, credentials) = (
                    s(a, 0, c),
                    s(a, 1, c),
                    s(a, 2, c),
                    s(a, 3, c),
                    s(a, 4, c),
                    s(a, 5, c),
                );
                let (base, csp) = with_page(|p| (p.url.clone(), p.csp.clone())).unwrap_or_default();
                let resolved = crate::engine::resolve_url(&base, &url).unwrap_or(url);
                let resolved = crate::engine::hsts_upgraded_url(&resolved);
                let resolved = match csp.check_load(
                    crate::web_security::ResourceKind::Connect,
                    &base,
                    &resolved,
                    None,
                ) {
                    Ok(u) => u,
                    Err(e) => {
                        return Ok(js(format!("0\u{3}\u{3}{resolved}\u{3}\u{3}{e}")));
                    }
                };
                let mut req = crate::engine::HttpRequest::get();
                req.method = if method.is_empty() {
                    "GET".into()
                } else {
                    method.to_ascii_uppercase()
                };
                req.body = body.into_bytes();
                if !ctype.is_empty() {
                    req.content_type = Some(ctype);
                }
                for pair in headers_raw.split('\u{2}') {
                    if let Some((k, v)) = pair.split_once('\u{1}') {
                        if k.eq_ignore_ascii_case("content-type") {
                            req.content_type = Some(v.to_string());
                        } else {
                            req.headers.push((k.to_string(), v.to_string()));
                        }
                    }
                }
                let credentialed = credentials == "include";
                req.credentials = match credentials.as_str() {
                    "include" => crate::engine::CredentialsMode::Include,
                    "omit" => crate::engine::CredentialsMode::Omit,
                    _ => crate::engine::CredentialsMode::SameOrigin,
                };
                let page_origin = crate::web_security::origin_of(&base).unwrap_or_default();
                let cross = crate::web_security::origin_of(&base)
                    != crate::web_security::origin_of(&resolved);
                // CORS preflight for non-simple cross-origin
                // requests, BEFORE the actual request is sent:
                // side-effecting requests must not reach the
                // server ahead of authorization.
                if cross {
                    let simple_method = matches!(req.method.as_str(), "GET" | "HEAD" | "POST");
                    let simple_ct = req.content_type.as_deref().is_none_or(|ct| {
                        let ct = ct
                            .split(';')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .to_ascii_lowercase();
                        matches!(
                            ct.as_str(),
                            "application/x-www-form-urlencoded"
                                | "multipart/form-data"
                                | "text/plain"
                        )
                    });
                    let non_simple_headers: Vec<String> = req
                        .headers
                        .iter()
                        .map(|(k, _)| k.to_ascii_lowercase())
                        .filter(|k| {
                            !matches!(
                                k.as_str(),
                                "accept" | "accept-language" | "content-language" | "range"
                            )
                        })
                        .collect();
                    if !simple_method || !simple_ct || !non_simple_headers.is_empty() {
                        let mut pre = crate::engine::HttpRequest::get();
                        pre.method = "OPTIONS".into();
                        pre.origin = Some(page_origin.clone());
                        pre.headers
                            .push(("Access-Control-Request-Method".into(), req.method.clone()));
                        if !non_simple_headers.is_empty() {
                            pre.headers.push((
                                "Access-Control-Request-Headers".into(),
                                non_simple_headers.join(", "),
                            ));
                        }
                        let blocked =
                            |msg: &str| Ok(js(format!("0\u{3}\u{3}{resolved}\u{3}\u{3}{msg}")));
                        match crate::engine::fetch_api(&resolved, &base, &pre) {
                            Ok(f) => {
                                let header = |name: &str| {
                                    f.headers
                                        .iter()
                                        .find(|(k, _)| k.eq_ignore_ascii_case(name))
                                        .map(|(_, v)| v.trim().to_string())
                                };
                                let acao_ok =
                                    header("access-control-allow-origin").is_some_and(|v| {
                                        v == page_origin || (v == "*" && !credentialed)
                                    });
                                let acam_ok =
                                    header("access-control-allow-methods").is_some_and(|v| {
                                        v.split(',').any(|m| {
                                            m.trim().eq_ignore_ascii_case(&req.method)
                                                || (m.trim() == "*" && !credentialed)
                                        })
                                    });
                                let acah = header("access-control-allow-headers")
                                    .unwrap_or_default()
                                    .to_ascii_lowercase();
                                let acah_ok = non_simple_headers.iter().all(|h| {
                                    acah.split(',').any(|x| x.trim() == h)
                                        || (acah.trim() == "*" && !credentialed)
                                });
                                let acac_ok = !credentialed
                                    || header("access-control-allow-credentials")
                                        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                                if !(acao_ok && acam_ok && acah_ok && acac_ok) {
                                    return blocked("CORS preflight blocked");
                                }
                            }
                            Err(_) => return blocked("CORS preflight failed"),
                        }
                    }
                }
                match crate::engine::fetch_api(&resolved, &base, &req) {
                    Ok(f) => {
                        // Redirects re-face connect-src.
                        if f.final_url != resolved
                            && csp
                                .check_load(
                                    crate::web_security::ResourceKind::Connect,
                                    &base,
                                    &f.final_url,
                                    None,
                                )
                                .is_err()
                        {
                            return Ok(js(format!(
                                "0\u{3}\u{3}{}\u{3}\u{3}CSP connect-src blocked redirect",
                                f.final_url
                            )));
                        }
                        // CORS response check: cross-origin
                        // needs ACAO matching the page origin;
                        // `*` never authorizes credentialed reads.
                        let cross_final = crate::web_security::origin_of(&base)
                            != crate::web_security::origin_of(&f.final_url);
                        if cross_final {
                            let header = |name: &str| {
                                f.headers
                                    .iter()
                                    .find(|(k, _)| k.eq_ignore_ascii_case(name))
                                    .map(|(_, v)| v.trim().to_string())
                            };
                            let acao_ok = header("access-control-allow-origin")
                                .is_some_and(|v| v == page_origin || (v == "*" && !credentialed));
                            let acac_ok = !credentialed
                                || header("access-control-allow-credentials")
                                    .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                            if !(acao_ok && acac_ok) {
                                return Ok(js(format!(
                                    "0\u{3}\u{3}{}\u{3}\u{3}CORS blocked",
                                    f.final_url
                                )));
                            }
                        }
                        let headers = f
                            .headers
                            .iter()
                            .map(|(k, v)| format!("{k}\u{1}{v}"))
                            .collect::<Vec<_>>()
                            .join("\u{2}");
                        Ok(js(format!(
                            "{}\u{3}{}\u{3}{}\u{3}{}\u{3}{}",
                            f.status,
                            f.content_type,
                            f.final_url,
                            headers,
                            f.body.chars().take(2_000_000).collect::<String>()
                        )))
                    }
                    Err(e) => Ok(js(format!("0\u{3}\u{3}{resolved}\u{3}\u{3}{e:?}"))),
                }
            }),
        ];
        for (name, func) in fns {
            ctx.register_global_builtin_callable(
                js_string!(*name),
                0,
                NativeFunction::from_fn_ptr(*func),
            )?;
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "boa-js"))]
mod tests {
    #[test]
    fn boa_evaluates_modern_js() {
        assert_eq!(super::eval_isolated("1+2").unwrap(), "3");
        assert!(super::eval_isolated("throw new Error('x')").is_err());
    }
    #[test]
    fn boa_page_dom_mutation() {
        let mut doc = crate::engine::parse_html(
            "<html><head><title>Old</title></head><body><div id=a>hi</div><script>document.title='New';var d=document.getElementById('a');d.textContent='changed';var s=document.createElement('span');s.textContent='!';d.appendChild(s);localStorage.setItem('k','v');console.log('ls='+localStorage.getItem('k'));document.querySelector('div').classList.add('on');</script></body></html>",
            "https://example.com/",
        );
        let r = super::run_page_scripts_boa(&mut doc);
        assert_eq!(r.ran, 1, "errors: {:?}", r.errors);
        assert_eq!(doc.title, "New");
        assert!(
            doc.plain_text().contains("changed!"),
            "{}",
            doc.plain_text()
        );
        assert!(r.console.iter().any(|c| c.contains("ls=v")));
    }
    #[test]
    fn boa_custom_element_shadow_template_trusted_types() {
        let mut doc = crate::engine::parse_html(
            "<html><body><x-card><span slot='t'>Hi</span></x-card><template id=tpl><b>Stamp</b></template><script>class XCard extends HTMLElement{connectedCallback(){const r=this.attachShadow({mode:'open'});r.innerHTML='<slot name=t></slot><p>Shadow</p>';}}customElements.define('x-card',XCard);const pol=trustedTypes.createPolicy('p',{createHTML:s=>s});const d=document.createElement('div');d.innerHTML=pol.createHTML('<i>TT</i>');document.body.appendChild(d);document.body.appendChild(document.getElementById('tpl').content.cloneNode(true));console.log('url='+new URL('https://example.com/a?b=1').hostname);</script></body></html>",
            "https://example.com/",
        );
        let r = super::run_page_scripts_boa(&mut doc);
        assert_eq!(r.ran, 1, "errors: {:?}", r.errors);
        let text = doc.plain_text();
        assert!(text.contains("Hi") && text.contains("Shadow"), "{text}");
        assert!(text.contains("TT") && text.contains("Stamp"), "{text}");
        assert!(r.console.iter().any(|c| c.contains("url=example.com")));
    }
    #[test]
    fn boa_defined_host_hidden_and_style_refresh() {
        let mut doc = crate::engine::parse_html(
            "<html><head><style>x-app:not(:defined){display:none}</style></head><body><x-app>Shown</x-app><script>class XApp extends HTMLElement{}customElements.define('x-app',XApp);console.log('host='+typeof globalThis.__cb_fetch);const st=document.createElement('style');st.textContent='x-app{color:rgb(1,2,3)}';document.head.appendChild(st);document.querySelector('x-app').style.setProperty('--c','red');document.querySelector('x-app').style.backgroundColor='blue';</script></body></html>",
            "https://example.com/",
        );
        let r = super::run_page_scripts_boa(&mut doc);
        assert_eq!(r.ran, 1, "errors: {:?}", r.errors);
        assert!(
            r.console.iter().any(|c| c.contains("host=undefined")),
            "{:?}",
            r.console
        );
        let x = doc.root.find_first("x-app").expect("x-app");
        assert!(x.attr("data-cb-defined").is_some());
        let style = x.attr("style").unwrap_or("");
        assert!(
            style.contains("--c: red") && style.contains("background-color: blue"),
            "{style}"
        );
        assert!(
            doc.stylesheets.len() >= 2,
            "JS style refreshed: {}",
            doc.stylesheets.len()
        );
    }
    #[test]
    fn boa_dynamic_script_and_module_transform() {
        assert!(
            super::transform_module("import x from './x.js';\nexport const y=1;")
                .contains("const y=1")
        );
        let mut doc = crate::engine::parse_html(
            "<html><body><p id=x>0</p><script>const s=document.createElement('script');s.textContent=\"document.getElementById('x').textContent='dyn'\";document.body.appendChild(s);</script></body></html>",
            "https://example.com/",
        );
        let r = super::run_page_scripts_boa(&mut doc);
        assert!(
            r.ran >= 2,
            "ran={} errors={:?} console={:?}",
            r.ran,
            r.errors,
            r.console
        );
        assert!(doc.plain_text().contains("dyn"), "{}", doc.plain_text());
    }
    #[test]
    fn boa_layout_apis_and_retained_runtime() {
        let mut doc = crate::engine::parse_html(
            "<html><head><style>#box{width:200px;height:100px;padding:10px;border:5px solid red;margin:20px}</style></head><body><div id=box>hi</div><button id=b>go</button><p id=out>0</p><script>const r=document.getElementById('box').getBoundingClientRect();console.log('rect='+r.width+'x'+r.height+'@'+r.left+','+r.top);console.log('off='+document.getElementById('box').offsetWidth+' client='+document.getElementById('box').clientWidth+' scroll='+document.getElementById('box').scrollWidth);let n=0;document.getElementById('b').addEventListener('click',()=>{n++;document.getElementById('out').textContent='clicked'+n;});window.__later=()=>{document.getElementById('out').textContent='later';};</script></body></html>",
            "https://example.com/",
        );
        let r = super::run_page_scripts_boa(&mut doc);
        assert_eq!(r.ran, 1, "errors: {:?}", r.errors);
        // width 200 + padding 20 + border 10 = 230 border box;
        // client = 220 (padding box).
        assert!(
            r.console.iter().any(|c| c.starts_with("rect=230x130@")),
            "{:?}",
            r.console
        );
        assert!(
            r.console
                .iter()
                .any(|c| c == "off=230 client=220 scroll=220"),
            "{:?}",
            r.console
        );
        // Retained realm: dispatch click by DOM path, eval, pump.
        assert!(super::boa_retained_alive());
        let path_str = super::boa_retained_eval(
            &mut doc,
            "(()=>{let el=document.getElementById('b');const p=[];while(el.parentNode&&el.parentNode.childNodes){p.unshift(el.parentNode.childNodes.indexOf(el));el=el.parentNode;}return p.join(',');})()",
        )
        .unwrap();
        let path: Vec<usize> = path_str
            .trim_matches(|c| c == '"' || c == ' ')
            .split(',')
            .filter_map(|v| v.trim().parse().ok())
            .collect();
        assert!(!path.is_empty(), "path {path_str}");
        assert!(super::boa_retained_dispatch(&mut doc, &path, "click"));
        assert!(
            doc.plain_text().contains("clicked1"),
            "{}",
            doc.plain_text()
        );
        let v = super::boa_retained_eval(&mut doc, "window.__later(); 40+2").unwrap();
        assert!(v.contains("42"), "{v}");
        assert!(doc.plain_text().contains("later"), "{}", doc.plain_text());
        assert!(super::boa_retained_pump(&mut doc));
        super::boa_retained_drop();
        assert!(!super::boa_retained_alive());
    }
    #[test]
    fn boa_csp_eval_host_hiding_and_dynamic_gate() {
        // script-src without 'unsafe-eval': eval, Function,
        // and the %Function% constructor bypass all blocked
        // by the Boa host hook; host natives unreachable.
        let mut doc = crate::engine::parse_html(
            "<html><head><meta http-equiv='Content-Security-Policy' content=\"script-src 'unsafe-inline'\"></head><body><script>const t=(name,fn)=>{try{fn();console.log(name+'=allowed')}catch(e){console.log(name+'=blocked')}};t('eval',()=>eval('1'));t('Function',()=>Function('return 1')());t('ctor',()=>(()=>{}).constructor('return 1')());t('asyncctor',()=>Object.getPrototypeOf(async function(){}).constructor('return 1')());console.log('bareH='+(typeof __H));console.log('fetchNative='+(typeof globalThis.__cb_fetch));console.log('driver='+(typeof globalThis.__cb_drain_timers));</script></body></html>",
            "https://example.com/",
        );
        let r = super::run_page_scripts_boa(&mut doc);
        assert_eq!(r.ran, 1, "errors: {:?}", r.errors);
        for want in [
            "eval=blocked",
            "Function=blocked",
            "ctor=blocked",
            "asyncctor=blocked",
            "bareH=undefined",
            "fetchNative=undefined",
            "driver=undefined",
        ] {
            assert!(r.console.iter().any(|c| c == want), "{want} in {:?}", r.console);
        }
        // Dynamic inline: nonce carried through structured
        // queue; unnonced and delimiter-smuggling payloads
        // blocked under script-src 'nonce-abc'.
        let mut doc = crate::engine::parse_html(
            "<html><head><meta http-equiv='Content-Security-Policy' content=\"script-src 'nonce-abc'\"></head><body><p id=out>x</p><script nonce=abc>const mk=(code,nonce)=>{const s=document.createElement('script');if(nonce)s.setAttribute('nonce',nonce);s.textContent=code;document.body.appendChild(s);};mk(\"document.getElementById('out').textContent='nonced'\",'abc');mk(\"document.getElementById('out').textContent='unnonced'\");mk('x\\u0001src\\u0002https://evil.example/x.js');</script></body></html>",
            "https://example.com/",
        );
        let r = super::run_page_scripts_boa(&mut doc);
        assert!(doc.plain_text().contains("nonced"), "{}", doc.plain_text());
        assert!(!doc.plain_text().contains("unnonced"), "{}", doc.plain_text());
        assert!(r.skipped >= 1, "skipped={} errors={:?}", r.skipped, r.errors);
        // connect-src 'none': fetch blocked before any network.
        let mut doc = crate::engine::parse_html(
            "<html><head><meta http-equiv='Content-Security-Policy' content=\"script-src 'unsafe-inline'; connect-src 'none'\"></head><body><script>fetch('https://evil.example/').then(()=>console.log('fetch=allowed')).catch(()=>console.log('fetch=blocked'));</script></body></html>",
            "https://example.com/",
        );
        let r = super::run_page_scripts_boa(&mut doc);
        assert!(
            r.console.iter().any(|c| c == "fetch=blocked"),
            "{:?} errors={:?}",
            r.console,
            r.errors
        );
    }
    #[test]
    fn boa_page_events_timers_fetch_shape() {
        let mut doc = crate::engine::parse_html(
            "<html><body><p id=x>0</p><script>let n=0;document.addEventListener('DOMContentLoaded',()=>{n++;});setTimeout(()=>{document.getElementById('x').textContent='timer';},0);window.addEventListener('load',()=>{n++;});</script></body></html>",
            "https://example.com/",
        );
        let r = super::run_page_scripts_boa(&mut doc);
        assert_eq!(r.ran, 1, "errors: {:?}", r.errors);
        assert!(doc.plain_text().contains("timer"), "{}", doc.plain_text());
        assert!(r.listeners >= 2);
    }
}
