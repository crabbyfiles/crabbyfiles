//! Local meta-search rework (Roshan 2026-12-25): the browser itself
//! queries user-chosen engines from the user's machine at human rate,
//! then dedupes / filters / re-ranks results locally. No Crabby
//! server, no query database, no API bill, no telemetry. Engines see
//! the user's IP and query exactly as if visited directly; Crabby
//! adds a clean view surface and user rules on top of the results.
//! Result-page parsing is generic (anchor extraction), so engine
//! redesigns degrade gracefully instead of breaking a scraper.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchEngine {
    pub name: &'static str,
    /// URL template containing `{q}`.
    pub template: &'static str,
    pub enabled: bool,
}

pub const DEFAULT_ENGINES: &[SearchEngine] = &[
    SearchEngine {
        name: "Mojeek",
        template: "https://www.mojeek.com/search?q={q}",
        enabled: true,
    },
    SearchEngine {
        name: "Brave",
        template: "https://search.brave.com/search?q={q}",
        enabled: true,
    },
    SearchEngine {
        name: "DuckDuckGo",
        template: "https://html.duckduckgo.com/html/?q={q}",
        enabled: true,
    },
    SearchEngine {
        name: "Marginalia",
        template: "https://search.marginalia.nu/search?query={q}",
        enabled: false,
    },
];

pub fn percent_encode_query(q: &str) -> String {
    let mut out = String::with_capacity(q.len());
    for b in q.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub fn query_url(engine: &SearchEngine, query: &str) -> String {
    engine
        .template
        .replace("{q}", &percent_encode_query(query.trim()))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchResult {
    pub title: String,
    pub url: String,
    pub snippet: String,
    pub source_engine: String,
    /// 0-based rank within its source engine.
    pub rank: usize,
}

/// Strip tracking parameters and normalize for dedupe.
pub fn normalize_url(raw: &str) -> String {
    let no_frag = raw.split('#').next().unwrap_or(raw);
    let (base, query) = match no_frag.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (no_frag, None),
    };
    let mut kept: Vec<&str> = Vec::new();
    if let Some(q) = query {
        for pair in q.split('&') {
            let key = pair.split('=').next().unwrap_or("");
            if key.starts_with("utm_")
                || matches!(
                    key,
                    "fbclid" | "gclid" | "msclkid" | "mc_cid" | "mc_eid" | "ref" | "ref_src"
                )
            {
                continue;
            }
            if !pair.is_empty() {
                kept.push(pair);
            }
        }
    }
    let base = base.strip_suffix('/').unwrap_or(base);
    // Lowercase scheme+host, keep path case.
    let normalized_base = match base.split_once("://") {
        Some((scheme, rest)) => {
            let (host, path) = match rest.find('/') {
                Some(i) => (&rest[..i], &rest[i..]),
                None => (rest, ""),
            };
            format!(
                "{}://{}{}",
                scheme.to_ascii_lowercase(),
                host.to_ascii_lowercase(),
                path
            )
        }
        None => base.to_string(),
    };
    if kept.is_empty() {
        normalized_base
    } else {
        format!("{}?{}", normalized_base, kept.join("&"))
    }
}

pub fn host_of(url: &str) -> String {
    let rest = url.split("://").nth(1).unwrap_or(url);
    rest.split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

#[derive(Clone, Debug, Default)]
pub struct UserRules {
    /// Hosts (or suffixes) never shown.
    pub blocked_hosts: Vec<String>,
    /// Hosts boosted above others at equal score.
    pub boosted_hosts: Vec<String>,
}

impl UserRules {
    fn blocked(&self, host: &str) -> bool {
        self.blocked_hosts
            .iter()
            .any(|b| host == b || host.ends_with(&format!(".{b}")))
    }
    fn boosted(&self, host: &str) -> bool {
        self.boosted_hosts
            .iter()
            .any(|b| host == b || host.ends_with(&format!(".{b}")))
    }
}

/// Merge results from multiple engines: dedupe by normalized URL
/// (keeping best rank, noting all sources), drop blocked hosts,
/// score by reciprocal rank across engines, boost user hosts.
/// Deterministic: ties broken by URL.
pub fn merge_results(
    per_engine: &[Vec<SearchResult>],
    rules: &UserRules,
    limit: usize,
) -> Vec<SearchResult> {
    use std::collections::BTreeMap;
    let mut by_url: BTreeMap<String, (SearchResult, f64, Vec<String>)> = BTreeMap::new();
    for results in per_engine {
        for r in results {
            let norm = normalize_url(&r.url);
            if !norm.starts_with("http://") && !norm.starts_with("https://") {
                continue;
            }
            let host = host_of(&norm);
            if rules.blocked(&host) {
                continue;
            }
            let score = 1.0 / (60.0 + r.rank as f64);
            match by_url.get_mut(&norm) {
                Some((existing, total, sources)) => {
                    *total += score;
                    if !sources.contains(&r.source_engine) {
                        sources.push(r.source_engine.clone());
                    }
                    if r.rank < existing.rank {
                        existing.rank = r.rank;
                        if existing.title.is_empty() {
                            existing.title = r.title.clone();
                        }
                    }
                    if existing.snippet.is_empty() {
                        existing.snippet = r.snippet.clone();
                    }
                }
                None => {
                    let mut kept = r.clone();
                    kept.url = norm.clone();
                    by_url.insert(norm, (kept, score, vec![r.source_engine.clone()]));
                }
            }
        }
    }
    let mut merged: Vec<(SearchResult, f64)> = by_url
        .into_values()
        .map(|(mut r, score, sources)| {
            if sources.len() > 1 {
                r.source_engine = sources.join("+");
            }
            let boost = if rules.boosted(&host_of(&r.url)) {
                0.01
            } else {
                0.0
            };
            (r, score + boost)
        })
        .collect();
    merged.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.url.cmp(&b.0.url))
    });
    merged.truncate(limit);
    merged.into_iter().map(|(r, _)| r).collect()
}

fn decode_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ")
}

fn strip_tags(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_tag = false;
    for c in s.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    decode_entities(&out)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Generic result extraction: anchors with absolute http(s) hrefs and
/// non-empty text, skipping engine-internal/navigation links.
pub fn extract_results(html: &str, engine_name: &str, engine_host: &str) -> Vec<SearchResult> {
    let lower = html.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find("<a ") {
        let start = pos + rel;
        let Some(tag_end_rel) = lower[start..].find('>') else {
            break;
        };
        let tag_end = start + tag_end_rel;
        let tag = &html[start..tag_end];
        let tag_lower = &lower[start..tag_end];
        pos = tag_end + 1;
        let Some(href_rel) = tag_lower.find("href=\"") else {
            continue;
        };
        let href_start = href_rel + 6;
        let Some(href_end_rel) = tag[href_start..].find('"') else {
            continue;
        };
        let href = decode_entities(&tag[href_start..href_start + href_end_rel]);
        if !href.starts_with("http://") && !href.starts_with("https://") {
            continue;
        }
        if host_of(&href) == engine_host {
            continue;
        }
        let Some(close_rel) = lower[pos..].find("</a>") else {
            break;
        };
        let title = strip_tags(&html[pos..pos + close_rel]);
        if title.chars().count() < 3 {
            continue;
        }
        let rank = out.len();
        out.push(SearchResult {
            title,
            url: href,
            snippet: String::new(),
            source_engine: engine_name.to_string(),
            rank,
        });
        if out.len() >= 50 {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(url: &str, rank: usize, engine: &str) -> SearchResult {
        SearchResult {
            title: format!("t{rank}"),
            url: url.to_string(),
            snippet: String::new(),
            source_engine: engine.to_string(),
            rank,
        }
    }

    #[test]
    fn query_url_encodes() {
        let e = &DEFAULT_ENGINES[0];
        assert_eq!(
            query_url(e, "rust browser & co"),
            "https://www.mojeek.com/search?q=rust+browser+%26+co"
        );
    }

    #[test]
    fn normalize_strips_tracking() {
        assert_eq!(
            normalize_url("HTTPS://Example.COM/Path/?utm_source=x&id=3#frag"),
            "https://example.com/Path?id=3"
        );
    }

    #[test]
    fn merge_dedupes_blocks_boosts() {
        let a = vec![
            r("https://spam.example/x", 0, "Mojeek"),
            r("https://good.example/a?utm_medium=m", 1, "Mojeek"),
            r("https://other.example/b", 2, "Mojeek"),
        ];
        let b = vec![
            r("https://good.example/a", 0, "Brave"),
            r("https://other.example/b", 1, "Brave"),
        ];
        let rules = UserRules {
            blocked_hosts: vec!["spam.example".into()],
            boosted_hosts: vec![],
        };
        let merged = merge_results(&[a, b], &rules, 10);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].url, "https://good.example/a");
        assert_eq!(merged[0].source_engine, "Mojeek+Brave");
        assert!(merged.iter().all(|x| !x.url.contains("spam")));
    }

    #[test]
    fn extract_generic_results() {
        let html = r#"<a href="https://www.mojeek.com/about">About</a>
        <a href="https://example.com/page">Example <b>Page</b> Title</a>
        <a href="/relative">Relative</a>
        <a href="https://rust-lang.org/">Rust Language</a>"#;
        let got = extract_results(html, "Mojeek", "www.mojeek.com");
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].title, "Example Page Title");
        assert_eq!(got[1].rank, 1);
    }

    #[test]
    fn hostile_html_never_panics() {
        for s in ["", "<a", "<a href=\"", "<a href=\"https://x", "<<<<>>>>"] {
            let _ = extract_results(s, "X", "x.example");
        }
    }
}
