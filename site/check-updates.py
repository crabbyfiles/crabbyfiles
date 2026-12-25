#!/usr/bin/env python3
"""Offline checker for site/updates.html, site/feed.xml, site/sitemap.xml.

Standalone: not wired into CI or any shared file. Run from the repo root:

    python3 site/check-updates.py

Validates: feed/sitemap XML well-formed; article anchors unique and dated
newest-first; no emoji in the page or feed; feed items match the HTML
anchors in the same order; app links in the page and sitemap match the
slugs/paths in apps/*/generated/website-page.json. Exits non-zero on any
failure. Standard library only, no network.
"""

import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SITE = ROOT / "site"
BASE = "https://crabbyfiles.com"

# Broad emoji ranges (pictographs, emoticons, dingbats, flags, symbols).
EMOJI = re.compile(
    "[\U0001F000-\U0001FAFF\u2600-\u27BF\uFE0F\u2190-\u21FF\u2B00-\u2BFF]"
)

errors = []


def check(cond, msg):
    if cond:
        print(f"ok: {msg}")
    else:
        errors.append(msg)
        print(f"FAIL: {msg}")


html = (SITE / "updates.html").read_text(encoding="utf-8")
feed_text = (SITE / "feed.xml").read_text(encoding="utf-8")

# XML well-formed.
try:
    feed = ET.parse(SITE / "feed.xml").getroot()
    check(feed.tag == "rss" and feed.get("version") == "2.0", "feed.xml is RSS 2.0")
except ET.ParseError as exc:
    feed = None
    check(False, f"feed.xml well-formed ({exc})")
try:
    sitemap = ET.parse(SITE / "sitemap.xml").getroot()
    check(sitemap.tag.endswith("urlset"), "sitemap.xml is a urlset")
except ET.ParseError as exc:
    sitemap = None
    check(False, f"sitemap.xml well-formed ({exc})")

# Articles: unique anchors, dates descending.
articles = re.findall(
    r'<article id="([^"]+)".*?<time datetime="(\d{4}-\d{2}-\d{2})">',
    html,
    re.S,
)
check(bool(articles), f"found {len(articles)} dated articles")
ids = [a for a, _ in articles]
dates = [d for _, d in articles]
check(len(ids) == len(set(ids)), "article anchors unique")
check(dates == sorted(dates, reverse=True), f"article dates descending {dates}")
check(
    all(a.startswith(d) for a, d in articles),
    "anchor ids start with their post date",
)
all_ids = re.findall(r'\bid="([^"]+)"', html)
check(len(all_ids) == len(set(all_ids)), "all HTML ids unique")

# No emoji.
check(not EMOJI.search(html), "no emoji in updates.html")
check(not EMOJI.search(feed_text), "no emoji in feed.xml")

# Feed items match HTML anchors, same order.
if feed is not None:
    links = [el.text or "" for el in feed.iter("link")][1:]  # skip channel link
    expected = [f"{BASE}/updates#{a}" for a in ids]
    check(links == expected, f"feed item links match HTML anchors {links}")

# App links match generated website-page.json slugs/paths.
apps = {}
for path in sorted(ROOT.glob("apps/*/generated/website-page.json")):
    data = json.loads(path.read_text(encoding="utf-8"))
    apps[data["slug"]] = data
check(len(apps) == 19, f"19 apps in apps/*/generated ({len(apps)})")
expected_paths = {data["path"] for data in apps.values()}
html_app_links = set(re.findall(r'href="(/apps/[a-z]+)"', html))
check(
    html_app_links == expected_paths,
    "updates.html app links == generated paths "
    f"(missing {sorted(expected_paths - html_app_links)}, "
    f"extra {sorted(html_app_links - expected_paths)})",
)
# Per-app accent dots match generated accents.
for slug, data in sorted(apps.items()):
    pattern = (
        r'style="background:'
        + re.escape(data["accent"])
        + r'"[^>]*></span>'
        + re.escape(data["name"])
    )
    check(bool(re.search(pattern, html)), f"{slug} accent {data['accent']} on page")

if sitemap is not None:
    ns = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}
    locs = [el.text or "" for el in sitemap.findall(".//sm:loc", ns)]
    check(len(locs) == len(set(locs)), "sitemap locs unique")
    check(f"{BASE}/updates" in locs, "sitemap lists /updates")
    check(f"{BASE}/" in locs, "sitemap lists home")
    missing = [p for p in sorted(expected_paths) if BASE + p not in locs]
    check(not missing, f"sitemap lists all 19 app pages (missing {missing})")

if errors:
    print(f"\n{len(errors)} failure(s)")
    sys.exit(1)
print("\nall checks passed")
