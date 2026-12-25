# site/ — crabbyfiles.com updates page (drop-in files)

The crabbyfiles.com site source and deploy pipeline are **not in this repo**
(no site directory, no GitHub Pages config on `main` as of 2026-12-25). The
live site serves per-app pages at `/apps/<slug>`. This folder therefore holds
self-contained files for whoever owns the site source (Chief) to drop in.
Nothing here deploys by itself, and nothing here is wired into CI.

## Files

| File | Deploy to | Notes |
|---|---|---|
| `updates.html` | `/updates` | Self-contained: inline CSS only, no scripts, no external assets. Semantic HTML, skip link, light/dark via `prefers-color-scheme`. Colors from `brand/BRAND_GUIDELINES.md` plus the Crabby Files accent `#E4572E` (`apps/files/generated/website-page.json`); per-app dot colors are each app's `accent` from `apps/*/generated/website-page.json`. |
| `feed.xml` | `/feed.xml` | RSS 2.0. `updates.html` already links it via `<link rel="alternate">` and footer/lede links. Item links are `https://crabbyfiles.com/updates#<anchor>`. |
| `sitemap.xml` | `/sitemap.xml` | Home, `/updates`, `/apps`, `/suite`, `/os`, `/contribute`, `/privacy`, and the 19 `/apps/<slug>` pages. Paths verified against `README.md` / `docs/` URLs on 2026-12-25. |
| `check-updates.py` | not deployed | Offline checker, standalone. Run: `python3 site/check-updates.py` from the repo root. |

## Deploy wiring still needed in the site source

1. **Nav link:** add an "Updates" link to `/updates` in the site's global
   header/nav (and footer if it has one). `updates.html` carries its own
   header/footer so it works standalone, but the rest of the site will not
   link to it until the site source does. If the site source has a shared
   header/footer template, prefer swapping this page's header/footer for the
   shared ones and keeping the `<main>` content + inline styles.
2. **Feed placement:** serve `feed.xml` at the site root (`/feed.xml`). If the
   site generator emits its own feed/sitemap, merge these entries into that
   instead of overwriting — and keep the anchor ids stable, since feed GUIDs
   point at them.
3. **Sitemap placement:** serve `sitemap.xml` at the site root and reference
   it from `robots.txt` (`Sitemap: https://crabbyfiles.com/sitemap.xml`) if
   the site source has one. Again, merge rather than overwrite if a generated
   sitemap already exists.
4. **Confirm `/privacy` is live before deploying the sitemap.**
   `docs/PRIVACY_STORE.md` names `https://crabbyfiles.com/privacy` as the
   privacy URL but describes it as "(once published)"; `updates.html`'s footer
   also links `/privacy`. If that page is not live yet, publish it first or
   drop the sitemap entry and footer link.
5. **No `/download` path is listed** in the sitemap or nav: no such URL is
   verified in `README.md`/`docs/` (README's "Download" is an in-page
   anchor). Downloads are linked to the GitHub release page instead. If the
   site source does have a download page, add it to both.
6. Clean-URL routing: `updates.html` assumes it is served at `/updates`
   (canonical link says so). If the host serves it at `/updates.html`, either
   add the rewrite or update the canonical/feed links.

## Adding a post

1. Add an `<article id="YYYY-MM-DD-short-slug">` at the **top** of the list in
   `updates.html` (newest first), with `<time datetime="YYYY-MM-DD">`.
2. Add a matching `<item>` at the top of `feed.xml` (same anchor in
   `<link>`/`<guid>`, RFC 822 `<pubDate>`), and bump `<lastBuildDate>`.
3. Bump the `/updates` `<lastmod>` in `sitemap.xml`.
4. Run `python3 site/check-updates.py` — it validates XML well-formedness,
   unique anchors, descending dates, no emoji, feed/HTML anchor agreement,
   and that app links match `apps/*/generated/website-page.json`.

## Editorial rules baked into the current posts

- Real landings only; every number is date-stamped ("as of December 25").
- Honest unsigned/pre-release wording throughout: SmartScreen and Gatekeeper
  warnings are stated, hash verification is asked for, and the macOS builds
  are plainly labelled not yet run on a real Mac.
- No invented social post URLs/handles, and no links to directory listings
  until they are live and approved.
- No emojis on the page (brand guidelines allow one per social post; this
  page keeps to zero).
