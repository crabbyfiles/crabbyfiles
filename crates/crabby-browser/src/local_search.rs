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
            _ => {
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                out.push('%');
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0f) as usize] as char);
            }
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
    // Lowercase scheme+host, keep path case. Built in one
    // buffer: the format!/to_ascii_lowercase version
    // allocated three Strings per result URL.
    let mut out = String::with_capacity(base.len() + query.map_or(0, |q| q.len() + 1));
    match base.split_once("://") {
        Some((scheme, rest)) => {
            let (host, path) = match rest.find('/') {
                Some(i) => (&rest[..i], &rest[i..]),
                None => (rest, ""),
            };
            out.extend(scheme.chars().map(|c| c.to_ascii_lowercase()));
            out.push_str("://");
            out.extend(host.chars().map(|c| c.to_ascii_lowercase()));
            out.push_str(path);
        }
        None => out.push_str(base),
    }
    if !kept.is_empty() {
        out.push('?');
        for (i, pair) in kept.iter().enumerate() {
            if i > 0 {
                out.push('&');
            }
            out.push_str(pair);
        }
    }
    out
}

/// One canonical spelling for a host or a user rule, so the
/// two sides of a blocked/boosted comparison cannot disagree
/// about the same host: brackets, case, leading/trailing
/// dots, percent/ideographic host spellings (the URL
/// parser's own decoding), inet_aton IPv4 forms, and IP
/// literals canonicalized with IPv4-mapped IPv6 folded to
/// the IPv4 address it connects to (`::ffff:127.0.0.1` and
/// `::ffff:7f00:1` are `127.0.0.1`). A spelling that does
/// not decode keeps its lowercased form, which can then
/// only match an identical rule.
fn normalize_host(host: &str) -> String {
    let host = host.trim();
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    // Bracketed/bare IPv6 keeps its colons and never goes
    // through host-spelling decoding (a `%` there is a zone
    // id, as in the URL parser).
    let decoded;
    let host = if host.contains(':') {
        host
    } else {
        decoded = crate::url::decode_host_spelling(host).unwrap_or_else(|| host.to_string());
        &decoded
    };
    let host = host.to_lowercase();
    let host = host.trim_matches('.');
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => v4.to_string(),
            std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => v4.to_string(),
                None => v6.to_string(),
            },
        };
    }
    if let Some(v4) = crate::url::parse_aton_ipv4(host) {
        return v4.to_string();
    }
    host.to_string()
}

pub fn host_of(url: &str) -> String {
    // Judge the spelling the URL parser sees: it strips
    // ASCII tab/LF/CR anywhere before parsing, so the
    // fallback below must too, or `blocked.exam<TAB>ple`
    // with a refused port keeps the control character in
    // the judged host and slips a blocked rule.
    let url = crate::url::preprocess_url_input(url);
    let url = url.as_str();
    // chief1111: parsed host -- userinfo/port spellings must
    // not evade blocked/boosted host rules.
    if let Some(parsed) = crate::url::parse_absolute(url) {
        return normalize_host(&parsed.host);
    }
    // Fallback for URLs the parser refuses (an out-of-range
    // port is the realistic one): the host is still judged,
    // normalized the same way, so `blocked.example.:99999`
    // cannot slip a blocked rule. Backslash ends the
    // authority like `/` does for special schemes, and a
    // bracketed IPv6 literal is taken whole -- splitting it
    // on `:` would yield an empty host that matches nothing.
    let rest = url.split("://").nth(1).unwrap_or(url);
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        stripped.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    normalize_host(host)
}

#[derive(Clone, Debug, Default)]
pub struct UserRules {
    /// Hosts (or suffixes) never shown.
    pub blocked_hosts: Vec<String>,
    /// Hosts boosted above others at equal score.
    pub boosted_hosts: Vec<String>,
}

impl UserRules {
    // Test-only conveniences: each re-normalizes both
    // lists per call. Hot callers must normalize once via
    // `normalized()` and judge against that (merge does).
    fn blocked(&self, host: &str) -> bool {
        self.normalized().blocked_normalized(&normalize_host(host))
    }
    fn boosted(&self, host: &str) -> bool {
        self.normalized().boosted_normalized(&normalize_host(host))
    }
    /// Normalize each rule list once. Rule lists are
    /// user-controlled with no cap here, and normalizing
    /// per comparison made merging quadratic in
    /// rules x results with a host decode (several
    /// allocations) per pair.
    fn normalized(&self) -> NormalizedRules {
        fn once(rules: &[String]) -> Vec<String> {
            // Sort + dedupe: duplicate spellings of one rule
            // are judged once, without a quadratic scan.
            let mut out: Vec<String> = rules
                .iter()
                .map(|rule| normalize_host(rule))
                .filter(|rule| !rule.is_empty())
                .collect();
            out.sort_unstable();
            out.dedup();
            out
        }
        NormalizedRules {
            blocked: once(&self.blocked_hosts),
            boosted: once(&self.boosted_hosts),
        }
    }
}

/// Rule lists normalized once per merge; hosts judged
/// against them are normalized once per result
/// ([`host_of`] already returns the canonical spelling).
struct NormalizedRules {
    blocked: Vec<String>,
    boosted: Vec<String>,
}

impl NormalizedRules {
    fn blocked_normalized(&self, host: &str) -> bool {
        rules_match_host(&self.blocked, host)
    }
    fn boosted_normalized(&self, host: &str) -> bool {
        rules_match_host(&self.boosted, host)
    }
}

/// Exact host or a subdomain of it, against a sorted,
/// deduped, normalized rule list. Both sides are
/// normalized first (see [`normalize_host`]): a rule typed
/// `BLOCKED.example.` must match the `blocked.example` the
/// parser produces, and vice versa. An empty rule matches
/// nothing -- the old byte-identical predicate let it match
/// any host ending in `.`, which blocked by accident of
/// spelling rather than by rule; empties are dropped when
/// the list is normalized, so they never reach here.
///
/// A rule matches exactly when it is the host itself or
/// the suffix after one of its dots, so membership is a
/// binary search per host suffix: O(labels x log rules)
/// instead of scanning every rule per result, which kept
/// merging quadratic in rules x results (uncapped on both
/// sides) even after normalization moved out of the loop.
fn rules_match_host(rules: &[String], host: &str) -> bool {
    let mut suffix = host;
    loop {
        if rules
            .binary_search_by(|rule| rule.as_str().cmp(suffix))
            .is_ok()
        {
            return true;
        }
        match suffix.find('.') {
            Some(dot) => suffix = &suffix[dot + 1..],
            None => return false,
        }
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
    // Rules normalized once for the whole merge; each
    // result host is normalized once by host_of.
    let rules = rules.normalized();
    let mut by_url: BTreeMap<String, (SearchResult, f64, Vec<String>, String)> = BTreeMap::new();
    for results in per_engine {
        for r in results {
            let norm = normalize_url(&r.url);
            if !norm.starts_with("http://") && !norm.starts_with("https://") {
                continue;
            }
            let host = host_of(&norm);
            if rules.blocked_normalized(&host) {
                continue;
            }
            let score = 1.0 / (60.0 + r.rank as f64);
            match by_url.get_mut(&norm) {
                Some((existing, total, sources, _)) => {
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
                    by_url.insert(norm, (kept, score, vec![r.source_engine.clone()], host));
                }
            }
        }
    }
    let mut merged: Vec<(SearchResult, f64)> = by_url
        .into_values()
        .map(|(mut r, score, sources, host)| {
            if sources.len() > 1 {
                r.source_engine = sources.join("+");
            }
            // Host computed once at insert (same normalized
            // URL, so the same host) instead of re-derived
            // and re-lowercased per merged result.
            let boost = if rules.boosted_normalized(&host) {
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
    // Sequential passes, in the original order (so
    // `&amp;lt;` still decodes to `<`), but a pass whose
    // needle is absent is skipped instead of allocating a
    // fresh copy of the string. `contains` is the same scan
    // `replace` would do, minus the allocation.
    let mut out = s.to_string();
    for (needle, replacement) in [
        ("&amp;", "&"),
        ("&lt;", "<"),
        ("&gt;", ">"),
        ("&quot;", "\""),
        ("&#39;", "'"),
        ("&nbsp;", " "),
    ] {
        if out.contains(needle) {
            out = out.replace(needle, replacement);
        }
    }
    out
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
    // Whitespace collapse in place of collect+join (same
    // split_whitespace tokenization, one output buffer).
    let decoded = decode_entities(&out);
    let mut collapsed = String::with_capacity(decoded.len());
    for token in decoded.split_whitespace() {
        if !collapsed.is_empty() {
            collapsed.push(' ');
        }
        collapsed.push_str(token);
    }
    collapsed
}

/// Generic result extraction: anchors with absolute http(s) hrefs and
/// non-empty text, skipping engine-internal/navigation links.
/// First ASCII case-insensitive occurrence of `needle` in
/// `haystack[from..]`, as an absolute byte index. Needles
/// are ASCII and UTF-8 continuation bytes are never ASCII,
/// so matches always land on char boundaries -- the same
/// positions searching a lowercased copy would report,
/// without copying (and lowercasing) the whole page first.
fn find_ascii_ci(haystack: &str, needle: &str, from: usize) -> Option<usize> {
    let (hay, needle) = (haystack.as_bytes(), needle.as_bytes());
    if needle.is_empty() || from > hay.len() || hay.len() - from < needle.len() {
        return None;
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
        .map(|rel| from + rel)
}

/// Anchors examined per result page. The 50-result cap
/// alone did not bound work: nested/unclosed anchors whose
/// stripped title stays under 3 chars (a huge tag soup
/// collapsing to nothing) never reach the cap, and each
/// one re-strips the shared tail -- quadratic in page size.
const MAX_EXAMINED_ANCHORS: usize = 1_000;
/// Title source bytes stripped per anchor; real result
/// titles are far shorter, and the stored title is
/// display text, not page content.
const MAX_TITLE_SOURCE_BYTES: usize = 16 * 1024;

pub fn extract_results(html: &str, engine_name: &str, engine_host: &str) -> Vec<SearchResult> {
    // host_of returns the normalized spelling; judge the
    // engine's own host in the same spelling.
    let engine_host = normalize_host(engine_host);
    let mut out = Vec::new();
    let mut examined = 0usize;
    let mut pos = 0usize;
    // Absolute index of the next `</a>` at or after the last
    // search point. `pos` only moves forward, so a cached
    // close at or after `pos` is still the first one; this
    // keeps nested/unclosed anchors (hostile result pages)
    // from rescanning the same tail per anchor.
    let mut close_cache: Option<usize> = None;
    while examined < MAX_EXAMINED_ANCHORS {
        let Some(start) = find_ascii_ci(html, "<a ", pos) else {
            break;
        };
        examined += 1;
        let Some(tag_end) = html[start..].find('>').map(|rel| start + rel) else {
            break;
        };
        let tag = &html[start..tag_end];
        pos = tag_end + 1;
        let Some(href_rel) = find_ascii_ci(tag, "href=\"", 0) else {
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
        let close = match close_cache {
            Some(cached) if cached >= pos => Some(cached),
            _ => {
                close_cache = find_ascii_ci(html, "</a>", pos);
                close_cache
            }
        };
        let Some(close) = close else {
            break;
        };
        // Cap the stripped source on a char boundary.
        let mut title_end = close.min(pos + MAX_TITLE_SOURCE_BYTES);
        while title_end > pos && !html.is_char_boundary(title_end) {
            title_end -= 1;
        }
        let title = strip_tags(&html[pos..title_end]);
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

    #[test]
    fn chief1111_host_of_strips_userinfo_and_port() {
        assert_eq!(host_of("https://x@blocked.example/"), "blocked.example");
        assert_eq!(host_of("https://blocked.example:443/"), "blocked.example");
        assert_eq!(host_of("https://[::1]:8080/"), "::1");
    }

    #[test]
    fn chief2211_blocked_rules_normalize_host_and_rule() {
        // Fallback path (out-of-range port refuses the URL):
        // trailing dot, percent spelling and a backslash
        // authority terminator must not evade the rule.
        assert_eq!(
            host_of("https://blocked.example.:99999/"),
            "blocked.example"
        );
        assert_eq!(
            host_of("https://%62locked.example.:99999/"),
            "blocked.example"
        );
        assert_eq!(
            host_of("https://blocked.example.:99999\\@good.example/"),
            "blocked.example"
        );
        // IPv4-mapped IPv6 folds to the IPv4 it connects to,
        // parsed and fallback spellings alike.
        assert_eq!(host_of("https://[::ffff:127.0.0.1]/"), "127.0.0.1");
        assert_eq!(host_of("https://[::ffff:7f00:1]:99999/"), "127.0.0.1");

        let rules = UserRules {
            blocked_hosts: vec!["BLOCKED.example.".into(), "127.0.0.1".into()],
            boosted_hosts: vec!["GOOD.example".into()],
        };
        assert!(rules.blocked("blocked.example"));
        assert!(rules.blocked("sub.BLOCKED.example."));
        assert!(rules.blocked(&host_of("https://blocked.example.:99999/")));
        assert!(rules.blocked(&host_of("https://[::ffff:127.0.0.1]/")));
        // The mapped spelling as a rule blocks the plain one.
        let mapped_rule = UserRules {
            blocked_hosts: vec!["[::ffff:127.0.0.1]".into()],
            boosted_hosts: vec![],
        };
        assert!(mapped_rule.blocked("127.0.0.1"));
        // Neighbours that are different hosts stay unblocked.
        assert!(!rules.blocked("notblocked.example"));
        assert!(!rules.blocked("blocked.example.evil.example"));
        assert!(!rules.blocked("127.0.0.2"));
        assert!(rules.boosted("www.good.example."));

        // Tab/LF/CR inside the host: the URL parser strips
        // them anywhere, so the parser-refused fallback must
        // judge the same host, not keep the control char.
        for control in ['\t', '\n', '\r'] {
            let url = format!("https://blocked.exam{control}ple:99999/x");
            assert_eq!(host_of(&url), "blocked.example", "{url:?}");
            assert!(rules.blocked(&host_of(&url)), "{url:?}");
        }

        // End to end: evasive spellings are dropped by merge.
        let results = vec![
            r("https://blocked.example.:99999/x", 0, "Mojeek"),
            r("https://[::ffff:127.0.0.1]/x", 1, "Mojeek"),
            r("https://blocked.exam\tple:99999/x", 2, "Mojeek"),
            r("https://good.example/a", 3, "Mojeek"),
        ];
        let merged = merge_results(&[results], &rules, 10);
        assert_eq!(merged.len(), 1, "{merged:?}");
        assert_eq!(merged[0].url, "https://good.example/a");
    }

    #[test]
    fn chief2211_rule_flood_merge_is_bounded() {
        // Rules x results must not re-normalize per
        // comparison, and membership must not linear-scan
        // every rule per result either: 8,000 non-matching
        // rules against 8,000 results is 64M comparisons
        // under a scan (seconds), but a binary search per
        // host suffix once the lists are sorted.
        let rules = UserRules {
            blocked_hosts: (0..8000).map(|i| format!("BLOCKED{i}.example.")).collect(),
            boosted_hosts: (0..8000).map(|i| format!("BOOSTED{i}.example.")).collect(),
        };
        let results: Vec<SearchResult> = (0..8000)
            .map(|i| r(&format!("https://host{i}.example/x"), i, "Mojeek"))
            .collect();
        let started = std::time::Instant::now();
        let merged = merge_results(&[results], &rules, 8000);
        assert_eq!(merged.len(), 8000);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "rules x results flood took {:?}",
            started.elapsed()
        );
    }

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

    #[test]
    fn chief1441_hostile_extract_and_normalize_edges() {
        // Uppercase tags/hrefs, nested unclosed anchors, and
        // entity double-decode order all keep old semantics.
        let html = "<A HREF=\"https://EXAMPLE.com/a\">Big Title</A>\
                    <a href=\"https://b.example/\">outer <a href=\"https://c.example/\">inner text</a> tail";
        let got = extract_results(html, "X", "x.example");
        assert_eq!(got.len(), 3, "{got:?}");
        assert_eq!(got[0].url, "https://EXAMPLE.com/a");
        assert_eq!(strip_tags("a &amp;lt; b"), "a < b");
        assert_eq!(strip_tags("  a \n\t b  "), "a b");
        assert_eq!(decode_entities("plain"), "plain");
        // Blocked/boosted subdomain predicate, incl. empty rule.
        let rules = UserRules {
            blocked_hosts: vec!["example.com".into(), String::new()],
            boosted_hosts: vec!["good.example".into()],
        };
        assert!(rules.blocked("example.com"));
        assert!(rules.blocked("sub.example.com"));
        assert!(!rules.blocked("notexample.com"));
        // chief2211: an empty rule matches nothing; it used
        // to match any host ending in `.` by accident.
        assert!(!rules.blocked("trailing."));
        assert!(rules.boosted("www.good.example"));
        assert_eq!(
            normalize_url("HTTP://User@EXAMPLE.com:8080/Path/?b=2&utm_x=1&a=1"),
            "http://user@example.com:8080/Path?b=2&a=1"
        );
        assert_eq!(percent_encode_query("a+b\u{1f600}"), "a%2Bb%F0%9F%98%80");
    }

    #[test]
    fn chief0641b_extract_results_hostile_anchor_soup_bounded() {
        // Thousands of nested anchors sharing one close,
        // each title collapsing under 3 chars: extraction
        // must terminate via the examined-anchor budget and
        // still find a later real result only within budget.
        let mut html = String::new();
        for i in 0..5_000 {
            html.push_str(&format!(
                "<a href=\"https://x{i}.example/\"><span {}>",
                "y".repeat(200)
            ));
        }
        html.push_str("x</a>");
        let out = extract_results(&html, "E", "engine.example");
        assert!(out.len() <= 50);
        // Normal page still extracts in order.
        let page = "<a href=\"https://a.example/\">Alpha result</a> \
                    <a href=\"https://b.example/\">Beta result</a>";
        let out = extract_results(page, "E", "engine.example");
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].title, "Alpha result");
        assert_eq!(out[1].rank, 1);
    }
}
