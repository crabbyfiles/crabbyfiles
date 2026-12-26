//! Boa JS bridge (feature `boa-js`, off by default).
//!
//! Boa 0.22.0 pure-Rust ECMAScript (Unlicense OR MIT). Audit:
//! DEPS_AUDIT.md. Page wiring (2026-12-26): scripts run in Boa
//! against the arena/index DOM ([`crate::dom_arena`]). JS element
//! wrappers hold only a numeric arena id — no Rust pointers in
//! the GC heap, so Boa tracing never sees DOM cycles. Host state
//! lives in a thread-local the native `__cb_*` functions borrow;
//! the JS prelude builds `window`/`document`/Element/Web APIs on
//! top. Honest limits: no MSE/video decoders, layout APIs return
//! zeros, fetch is synchronous under a Promise, timers drain
//! after load (no live event loop yet).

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
    pub dom: ArenaDom,
    pub url: String,
    pub console: Vec<String>,
    pub storage: HashMap<String, String>,
    pub session_storage: HashMap<String, String>,
    pub navigation: Option<String>,
    pub cookie: String,
    pub csp: crate::web_security::CspSet,
    pub base_url: String,
    pub referrer_policy: crate::transport_security::ReferrerPolicy,
}

thread_local! {
    pub static PAGE: RefCell<Option<PageState>> = const { RefCell::new(None) };
}

pub fn with_page<R>(f: impl FnOnce(&mut PageState) -> R) -> Option<R> {
    PAGE.with(|p| p.borrow_mut().as_mut().map(f))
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
    ctx.runtime_limits_mut().set_loop_iteration_limit(50_000_000);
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
    out: &mut Vec<(Option<String>, String, String, Option<String>, Option<String>)>,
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
    PAGE.with(|p| {
        *p.borrow_mut() = Some(PageState {
            dom: ArenaDom::from_element(&doc.root),
            url: doc.source_url.clone(),
            console: Vec::new(),
            storage: HashMap::new(),
            session_storage: HashMap::new(),
            navigation: None,
            cookie: String::new(),
            csp: doc.csp.clone(),
            base_url: doc.base_url.clone(),
            referrer_policy: doc.referrer_policy,
        })
    });
    let mut ctx = match Context::builder()
        .module_loader(std::rc::Rc::new(IdleModuleLoader))
        .build()
    {
        Ok(ctx) => ctx,
        Err(e) => {
            report.errors.push(format!("boa context: {e}"));
            return report;
        }
    };
    ctx.runtime_limits_mut().set_loop_iteration_limit(200_000_000);
    if let Err(e) = host::register(&mut ctx) {
        report.errors.push(format!("boa host register: {e}"));
        return report;
    }
    let prelude = prelude_js(&doc.source_url, doc.csp.allows_eval());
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
        let code = match src {
            Some(src) => {
                let Some(url) = crate::engine::resolve_url(&doc.base_url, src) else {
                    report.failed += 1;
                    report.errors.push(format!("script src {src} not loadable"));
                    continue;
                };
                // Same gate as own-JS: HSTS upgrade, CSP
                // script-src/mixed-content, referrer policy,
                // nosniff, COEP/CORP, SRI, truncation.
                let url = crate::engine::hsts_upgraded_url(&url);
                let url = match doc.csp.check_load(
                    crate::web_security::ResourceKind::ScriptElem,
                    &doc.source_url.clone(),
                    &url,
                    nonce.as_deref(),
                ) {
                    Ok(url) => url,
                    Err(e) => {
                        report.skipped += 1;
                        report.errors.push(e);
                        continue;
                    }
                };
                match crate::engine::fetch_subresource_with_referrer(
                    &url,
                    &doc.source_url.clone(),
                    doc.referrer_policy,
                ) {
                    Ok(f) => {
                        if let Some(reason) = crate::transport_security::nosniff_block(
                            &f.headers,
                            crate::transport_security::NosniffKind::Script,
                        ) {
                            report.skipped += 1;
                            report.errors.push(format!("script {url}: {reason}"));
                            continue;
                        }
                        if let Some(reason) = doc.embedding_block_for(
                            &f.final_url,
                            &f.headers,
                            crate::transport_security::EmbedMode::NoCors,
                        ) {
                            report.skipped += 1;
                            report.errors.push(format!("script {url}: {reason}"));
                            continue;
                        }
                        if let Some(integrity) = integrity {
                            if let Err(e) =
                                crate::web_security::verify_integrity(integrity, &f.bytes)
                            {
                                report.skipped += 1;
                                report.errors.push(format!("script {url}: {e}"));
                                continue;
                            }
                        }
                        if f.bytes.len() <= 4_500_000 && !f.body_truncated {
                            String::from_utf8_lossy(&f.bytes).into_owned()
                        } else if f.body.len() <= 4_500_000 && !f.body_truncated {
                            f.body
                        } else {
                            report.skipped += 1;
                            report.errors.push(format!("script {url}: truncated/oversize"));
                            continue;
                        }
                    }
                    Err(e) => {
                        report.failed += 1;
                        report.errors.push(format!("script {url}: {e:?}"));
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
        drain_dynamic(&mut ctx, doc, &mut report);
    }
    // Fire DOMContentLoaded/load + drain timers (capped in prelude).
    let _ = ctx.eval(Source::from_bytes("__cb_fire_load(); __cb_drain_timers();"));
    drain_dynamic(&mut ctx, doc, &mut report);
    let _ = ctx.eval(Source::from_bytes("__cb_drain_timers();"));
    let _ = ctx.run_jobs();
    if let Ok(v) = ctx.eval(Source::from_bytes("__cb_listener_count()")) {
        report.listeners = v.as_number().unwrap_or(0.0) as usize;
    }
    PAGE.with(|p| {
        if let Some(state) = p.borrow_mut().take() {
            doc.root = state.dom.to_element();
            let title = state.dom.title();
            if !title.is_empty() {
                doc.title = title;
            }
            report.console = state.console;
            report.navigation = state.navigation;
        }
    });
    doc.refresh_inline_stylesheets();
    doc.image_count = doc.root.count_tag("img");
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

#[cfg(feature = "boa-js")]
fn drain_dynamic(ctx: &mut boa_engine::Context, doc: &Document, report: &mut BoaPageReport) {
    use boa_engine::Source;
    for _ in 0..64 {
        let Ok(v) = ctx.eval(Source::from_bytes("__cb_take_dynamic_scripts()")) else {
            return;
        };
        let raw = v
            .to_string(ctx)
            .map(|j| j.to_std_string_lossy())
            .unwrap_or_default();
        if raw.is_empty() {
            return;
        }
        for entry in raw.split('\u{2}') {
            let Some((kind, payload)) = entry.split_once('\u{1}') else {
                continue;
            };
            let code = if kind == "src" {
                let Some(url) = crate::engine::resolve_url(&doc.base_url, payload) else {
                    report.failed += 1;
                    continue;
                };
                let url = crate::engine::hsts_upgraded_url(&url);
                let url = match doc.csp.check_load(
                    crate::web_security::ResourceKind::ScriptElem,
                    &doc.source_url.clone(),
                    &url,
                    None,
                ) {
                    Ok(url) => url,
                    Err(e) => {
                        report.skipped += 1;
                        report.errors.push(e);
                        continue;
                    }
                };
                match crate::engine::fetch_subresource_with_referrer(
                    &url,
                    &doc.source_url.clone(),
                    doc.referrer_policy,
                ) {
                    Ok(f) if f.bytes.len() <= 4_500_000 && !f.body_truncated => {
                        String::from_utf8_lossy(&f.bytes).into_owned()
                    }
                    Ok(f) if f.body.len() <= 4_500_000 && !f.body_truncated => f.body,
                    Ok(_) => {
                        report.skipped += 1;
                        continue;
                    }
                    Err(e) => {
                        report.failed += 1;
                        if report.errors.len() < 20 {
                            report.errors.push(format!("dynamic {url}: {e:?}"));
                        }
                        continue;
                    }
                }
            } else {
                if !doc.csp.allows_inline(
                    crate::web_security::ResourceKind::ScriptElem,
                    None,
                    payload,
                ) {
                    report.skipped += 1;
                    continue;
                }
                payload.to_string()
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

fn prelude_js(url: &str, allows_eval: bool) -> String {
    let url_json = format!("{:?}", url);
    PRELUDE
        .replace("__CB_URL__", &url_json)
        .replace("__CB_ALLOWS_EVAL__", if allows_eval { "true" } else { "false" })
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
                with_page(|p| p.dom.set_attr(id(a, 0), &name, &v));
                Ok(JsValue::undefined())
            }),
            f!("__cb_remove_attr", |_, a, c| {
                let name = s(a, 1, c);
                with_page(|p| p.dom.remove_attr(id(a, 0), &name));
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
                with_page(|p| p.dom.set_text_content(id(a, 0), &t));
                Ok(JsValue::undefined())
            }),
            f!("__cb_inner_html", |_, a, _| Ok(js(with_page(|p| p
                .dom
                .inner_html(id(a, 0)))
            .unwrap_or_default()))),
            f!("__cb_set_inner_html", |_, a, c| {
                let h = s(a, 1, c);
                with_page(|p| p.dom.set_inner_html(id(a, 0), &h));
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
                with_page(|p| p.dom.append_child(id(a, 0), id(a, 1))).unwrap_or(false)
            ))),
            f!("__cb_insert_before", |_, a, _| {
                let before = n(a, 2);
                Ok(JsValue::from(
                    with_page(|p| {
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
                with_page(|p| p.dom.remove(id(a, 0)));
                Ok(JsValue::undefined())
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
                with_page(|p| {
                    if which == "session" {
                        p.session_storage.insert(k, v);
                    } else {
                        p.storage.insert(k, v);
                    }
                });
                Ok(JsValue::undefined())
            }),
            f!("__cb_storage_remove", |_, a, c| {
                let (which, k) = (s(a, 0, c), s(a, 1, c));
                with_page(|p| {
                    if which == "session" {
                        p.session_storage.remove(&k);
                    } else {
                        p.storage.remove(&k);
                    }
                });
                Ok(JsValue::undefined())
            }),
            f!("__cb_storage_clear", |_, a, c| {
                let which = s(a, 0, c);
                with_page(|p| {
                    if which == "session" {
                        p.session_storage.clear();
                    } else {
                        p.storage.clear();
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
                // method, url, body, headers(k\u1v pairs \u2-joined), content-type
                let (method, url, body, headers_raw, ctype) =
                    (s(a, 0, c), s(a, 1, c), s(a, 2, c), s(a, 3, c), s(a, 4, c));
                let (base, csp) = with_page(|p| (p.url.clone(), p.csp.clone()))
                    .unwrap_or_default();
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
                    method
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
                match crate::engine::fetch_api(&resolved, &base, &req) {
                    Ok(f) => {
                        // CORS: cross-origin responses need ACAO
                        // matching the page origin (or *).
                        let cross = crate::web_security::origin_of(&base)
                            != crate::web_security::origin_of(&f.final_url);
                        if cross {
                            let acao = f.headers.iter().find(|(k, _)| {
                                k.eq_ignore_ascii_case("access-control-allow-origin")
                            });
                            let page_origin =
                                crate::web_security::origin_of(&base).unwrap_or_default();
                            let ok = acao.is_some_and(|(_, v)| {
                                v.trim() == "*" || v.trim() == page_origin
                            });
                            if !ok {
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
            f!("__cb_fetch", |_, a, c| {
                // Synchronous fetch under Promise (honest limit).
                let url = s(a, 0, c);
                let (base, csp) = with_page(|p| (p.url.clone(), p.csp.clone()))
                    .unwrap_or_default();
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
                match crate::engine::fetch_subresource(&resolved) {
                    Ok(f) => Ok(js(format!(
                        "{}\u{1}{}\u{1}{}",
                        f.status,
                        f.content_type,
                        f.body.chars().take(2_000_000).collect::<String>()
                    ))),
                    Err(e) => Ok(js(format!("0\u{1}\u{1}{e:?}"))),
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
        assert!(r.console.iter().any(|c| c.contains("host=undefined")), "{:?}", r.console);
        let x = doc.root.find_first("x-app").expect("x-app");
        assert!(x.attr("data-cb-defined").is_some());
        let style = x.attr("style").unwrap_or("");
        assert!(style.contains("--c: red") && style.contains("background-color: blue"), "{style}");
        assert!(doc.stylesheets.len() >= 2, "JS style refreshed: {}", doc.stylesheets.len());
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
