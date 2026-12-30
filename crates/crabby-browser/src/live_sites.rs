//! Live-site compatibility probes: try modern
//! JS-heavy sites — YouTube first — through our own fetch + parse
//! path and report honestly what loads, what breaks, and which
//! video/MSE/codec gaps block playback. No fake success: a probe
//! that only fetched HTML says so; playback is claimed only when a
//! decoder actually produces frames (none does for web video yet).

use crate::engine::{fetch, parse_html};

#[derive(Clone, Copy, Debug)]
pub struct LiveSite {
    pub name: &'static str,
    pub url: &'static str,
    pub expect_text: &'static str,
}

pub const LIVE_SITES: &[LiveSite] = &[
    LiveSite {
        name: "example",
        url: "https://example.com/",
        expect_text: "documentation examples",
    },
    LiveSite {
        name: "youtube",
        url: "https://www.youtube.com/",
        expect_text: "YouTube",
    },
    LiveSite {
        name: "youtube-watch",
        // Public, long-lived test video (first YouTube video).
        url: "https://www.youtube.com/watch?v=jNQXAC9IVRw",
        expect_text: "YouTube",
    },
    LiveSite {
        name: "github",
        url: "https://github.com/crabbyfiles/crabbyfiles",
        expect_text: "crabbyfiles",
    },
    LiveSite {
        name: "wikipedia",
        url: "https://en.wikipedia.org/wiki/Web_browser",
        expect_text: "browser",
    },
    LiveSite {
        name: "hacker-news",
        url: "https://news.ycombinator.com/",
        expect_text: "Hacker News",
    },
];

#[derive(Clone, Debug, Default)]
pub struct ProbeReport {
    pub site: String,
    pub url: String,
    pub fetched: bool,
    pub status: u16,
    pub final_url: String,
    pub bytes: usize,
    pub title: String,
    pub plain_text_chars: usize,
    pub links: usize,
    pub script_tags: usize,
    pub video_tags: usize,
    pub mentions_mse: bool,
    pub mentions_codecs: Vec<String>,
    pub expect_found: bool,
    pub error: String,
    pub verdict: String,
}

const CODEC_MARKERS: &[&str] = &[
    "avc1", "vp9", "vp09", "av01", "mp4a", "opus", "h264", "webm",
];

pub fn analyze_html(site: &LiveSite, final_url: &str, status: u16, html: &str) -> ProbeReport {
    let doc = parse_html(html, final_url);
    let text = doc.plain_text();
    let lower = html.to_ascii_lowercase();
    let codecs: Vec<String> = CODEC_MARKERS
        .iter()
        .filter(|m| lower.contains(**m))
        .map(|m| m.to_string())
        .collect();
    let mut report = ProbeReport {
        site: site.name.to_string(),
        url: site.url.to_string(),
        fetched: true,
        status,
        final_url: final_url.to_string(),
        bytes: html.len(),
        title: doc.title.clone(),
        plain_text_chars: text.chars().count(),
        links: doc.links().len(),
        script_tags: lower.matches("<script").count(),
        video_tags: lower.matches("<video").count(),
        mentions_mse: lower.contains("mediasource") || lower.contains("sourcebuffer"),
        mentions_codecs: codecs,
        expect_found: text.contains(site.expect_text) || doc.title.contains(site.expect_text),
        error: String::new(),
        verdict: String::new(),
    };
    report.verdict = verdict(&report);
    report
}

fn verdict(r: &ProbeReport) -> String {
    if !r.fetched {
        return format!("fetch failed: {}", r.error);
    }
    let mut parts = vec![format!(
        "HTML fetched ({} {}, {} bytes), parsed: title {:?}, {} text chars, {} links, {} scripts",
        r.status, r.final_url, r.bytes, r.title, r.plain_text_chars, r.links, r.script_tags
    )];
    if r.video_tags > 0 || r.mentions_mse {
        parts.push(format!(
            "video path present ({} <video>, MSE mentions: {}, codecs: {}) but playback NOT possible yet: no MediaSource Extensions implementation, no H.264/VP9/AV1 video decoder wired into Browser, no EME/DRM (legally unavailable to independents)",
            r.video_tags,
            r.mentions_mse,
            if r.mentions_codecs.is_empty() {
                "none named".to_string()
            } else {
                r.mentions_codecs.join("/")
            }
        ));
    }
    if r.script_tags > 20 {
        parts.push(
            "JS-heavy app shell: static HTML is mostly bootstrap; Boa page wiring (feature boa-js + CRABBY_BROWSER_JS=boa) runs scripts against arena DOM with custom elements/shadow DOM/trusted types; remaining gaps are layout APIs (zeros), live event loop, and media"
                .to_string(),
        );
    }
    if !r.expect_found {
        parts.push("expected text not found in parsed output".to_string());
    }
    parts.join("; ")
}

/// Network probe. Ignored in normal test runs; run explicitly.
pub fn probe(site: &LiveSite) -> ProbeReport {
    match fetch(site.url) {
        Ok(f) => analyze_html(site, &f.final_url, f.status, &f.body),
        Err(e) => ProbeReport {
            site: site.name.to_string(),
            url: site.url.to_string(),
            fetched: false,
            error: format!("{e:?}"),
            verdict: format!("fetch failed: {e:?}"),
            ..Default::default()
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn youtube_like_fixture_reports_video_gap() {
        let site = LIVE_SITES.iter().find(|s| s.name == "youtube").unwrap();
        let html = r#"<html><head><title>YouTube</title></head><body>
        <script>var yt={};</script><video src="blob:x"></video>
        <p>YouTube</p><script>MediaSource SourceBuffer avc1 vp9 opus</script>
        </body></html>"#;
        let r = analyze_html(site, site.url, 200, html);
        assert!(r.fetched && r.expect_found);
        assert_eq!(r.video_tags, 1);
        assert!(r.mentions_mse);
        assert!(r.verdict.contains("playback NOT possible yet"));
    }

    #[test]
    #[ignore = "network: run explicitly for live-site compat"]
    fn live_sites_probe() {
        for site in LIVE_SITES {
            let r = probe(site);
            println!("[{}] {}", r.site, r.verdict);
            assert!(r.fetched, "{} fetch failed: {}", r.site, r.error);
        }
    }
}
