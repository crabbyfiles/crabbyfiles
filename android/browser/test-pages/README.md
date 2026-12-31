# Crabby Browser Android — local JS/UI test pages

Self-contained fixtures for on-device proof of the rendered mode and the
mobile JavaScript slice. No external resources (the only images are inline
`data:` SVGs), large tap targets, and big visible state text so a screenshot
alone proves the behavior. Each page states its expected behavior on the page
itself and shows a green `PASS-…` marker only when the interaction actually
worked; the marker element starts empty, so its text cannot appear unless
script ran and the interaction happened.

Serve locally and open on the device with the harness in `../proof/`
(see `../proof/README.md`), or any static server:

```sh
python3 -m http.server 8765 --directory android/browser/test-pages
adb reverse tcp:8765 tcp:8765
# then open http://127.0.0.1:8765/counter.html in Crabby Browser
```

Note: the app asks for confirmation before opening http / private-address
links that arrive from another app, so intent-launched pages show an
"Open link from another app?" dialog first. Typing the URL in the omnibox
also asks before fetching a private target.

## Pages

| Page | Exercises | Interaction | PASS marker |
| --- | --- | --- | --- |
| `counter.html` | `addEventListener('click')`, `textContent` | Tap button 3x; count increments | `PASS-COUNTER count=3` (or higher) |
| `dom-append.html` | `createElement`, `appendChild` | Tap button 3x; numbered items append | `PASS-DOM-APPEND items=3` (or higher) |
| `style-change.html` | `classList.toggle`, `element.style` | Tap button; box grey/small ↔ pink/large, state text flips | `PASS-STYLE-CHANGE` (first ON) |
| `input-echo.html` | text input, `input` event, `input.value` | Tap field, type 3+ chars; heading echoes live | `PASS-INPUT-ECHO len=N` |
| `list-render.html` | load-time script render from a JS array | None; list renders on load | `PASS-LIST-RENDER items=5` |
| `tabs.html` | SPA-style tab switch, `classList.add/remove`, `display` | Tap TAB 2 or TAB 3; only that panel shows, no navigation | `PASS-TABS panel=2` (or 3) |
| `timer.html` | `setInterval` 1s, `Date` clock | None; wait — ticks/clock advance every second | `PASS-TIMER ticks=N` (N≥2) |
| `layout.html` | fixed header, heading scale, links, 4-column table, image sizing (fixed 200x100 + full-width) | Scroll; tap bottom button | `PASS-LAYOUT-CLICKED` |

`layout.html` echoes gaps seen on real pages (example.com-style heading/link
layout, news-list tables, article image sizing, fixed site headers) in a
deterministic local form.

## Script style

Page scripts deliberately use a conservative subset (ES5-style `var`,
function expressions, `getElementById`, `addEventListener`, `classList`,
`createElement`/`appendChild`, `setInterval`) so a failure points at engine
coverage, not at exotic syntax.
