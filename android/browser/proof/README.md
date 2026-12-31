# Razr proof harness — Crabby Browser Android test pages

`razr-proof.sh` drives the local fixtures in `../test-pages/` on a real
device and captures before/after screenshots plus a logcat crash check.
It is non-destructive: no uninstall, no `pm clear`, no data deletion. It
touches only the `adb reverse` forward (removed on exit), an optional
`adb install -r` (keeps app data), and the logcat buffer (`logcat -c`).

## Prerequisites

- `adb` and `python3` on PATH.
- Device attached (USB or wireless debugging), authorized, **unlocked**,
  screen on. The script sends a wake keyevent but cannot unlock the device.
- Crabby Browser installed, or an APK to install via `--apk`.
- Rendered mode enabled in the app (menu toggle; it is the preference when
  the engine returns a display list). If pages open in reader mode instead,
  taps land on reader rows and PASS markers will not appear — check the
  first `*-before.png` and flip the menu toggle, then re-run.

## Exact run steps

From the repo root, with the debug APK built (see `../README.md`):

```sh
# 1. Confirm the device is visible and authorized.
adb devices

# 2. Run the full suite (installs the APK, serves test-pages on :8765,
#    forwards the port, screenshots every page before/after interaction).
android/browser/proof/razr-proof.sh \
  --apk path/to/browser-debug.apk \
  --out /tmp/crabby-proof-$(date +%Y%m%d-%H%M)

# 3. Inspect the results: each *-after.png should show that page's green
#    PASS marker (see ../test-pages/README.md for the marker per page),
#    and logcat.txt should contain no FATAL EXCEPTION for the app.
ls /tmp/crabby-proof-*/   # use the actual --out directory
```

Useful variations:

```sh
# Already-installed app, no reinstall:
android/browser/proof/razr-proof.sh

# One page only, specific device, slower load wait:
android/browser/proof/razr-proof.sh --pages "counter" \
  --serial <serial-from-adb-devices> --load-wait 8

# Different port if 8765 is taken:
android/browser/proof/razr-proof.sh --port 8899
```

## How a page is driven

1. `python3 -m http.server` serves `../test-pages/` on `127.0.0.1:<port>`;
   `adb reverse tcp:<port> tcp:<port>` makes it reachable from the device
   as `http://127.0.0.1:<port>/<page>.html`. No LAN exposure.
2. The page is launched with an explicit VIEW intent:
   `am start -a android.intent.action.VIEW -d <url> -n com.crabbyfiles.browser/.MainActivity`
   (explicit component, so no browser chooser appears).
3. The app asks before opening http / private-address links from other
   apps ("Open link from another app?", button "Open"). The script finds
   that native dialog via `uiautomator dump` and taps "Open" automatically
   (`--no-confirm` disables this). The rendered page itself is Canvas and
   not visible to uiautomator, so page interaction uses coordinates.
4. Screenshot `<page>-before.png`, then the page's interaction:
   - `counter`, `dom-append`: three taps (PASS at 3).
   - `style-change`, `tabs`, `layout`: one tap.
   - `input-echo`: one tap to focus the field, then `adb input text`
     (`--input-text`, default `hello`).
   - `timer`: wait 4 s so ticks advance between screenshots.
   - `list-render`: nothing (load-time render).
5. Screenshot `<page>-after.png`. After all pages, `logcat -d` is saved to
   `logcat.txt` and grepped for `FATAL EXCEPTION` / process death for
   `com.crabbyfiles.browser`; any hit (or a failed screenshot/tap) makes
   the script exit non-zero and lists the failures.

## Tap coordinates

Default tap point is `540 900` device pixels, which is a guess. The right
point depends on device resolution, app chrome height, and where the
rendered button lands. Calibrate from the first run's `*-before.png`
screenshots, then override globally or per page:

```sh
android/browser/proof/razr-proof.sh --tap "540 1050"

TAP_COUNTER="540 1050" TAP_TABS="900 800" TAP_INPUT_ECHO="540 950" \
  android/browser/proof/razr-proof.sh
```

Per-page env vars: `TAP_COUNTER`, `TAP_DOM_APPEND`, `TAP_STYLE_CHANGE`,
`TAP_INPUT_ECHO`, `TAP_TABS`, `TAP_LAYOUT` (each `"X Y"`). For `tabs`,
point at TAB 2 or TAB 3 (PASS requires a non-first tab). For `layout`,
the confirm button is at the bottom of a long page — scroll first by hand
or point the tap at wherever the button is after scrolling; the layout
screenshot itself (fixed header, table columns, image sizing) is the main
proof for that page.

## Assumptions to verify on first device run

- VIEW intent + explicit component opens the page in the existing task
  (`singleTop` activity, `onNewIntent` handles it) rather than stacking
  activities.
- The confirm dialog's positive button text is exactly `Open` (from
  `MainActivity.confirmOpen`) and uiautomator can dump it while the app
  is foreground.
- `127.0.0.1` via `adb reverse` is treated as a private host (confirm
  dialog, then `allowPrivate = true` fetch) and the fetch succeeds.
- Rendered mode is on; otherwise pages show in reader mode and taps do
  not reach page buttons/inputs.
- The soft keyboard does not cover the echo heading / PASS marker on
  `input-echo` in the after screenshot (dismiss it by hand and re-shoot
  if it does).
