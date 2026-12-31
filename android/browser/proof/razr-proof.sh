#!/usr/bin/env bash
# Razr proof harness for Crabby Browser Android test pages.
#
# Serves ../test-pages over a local HTTP server, forwards the port to the
# device with `adb reverse`, optionally installs an APK, then for each page:
# launches it via a VIEW intent, confirms the app's http/private-address
# dialog if it appears, screenshots before/after a configurable tap (or
# typed text / a wait, per page), and finally checks logcat for crashes.
#
# Non-destructive: no uninstall, no pm clear, no data deletion. The only
# device state touched is the adb reverse forward (removed on exit), the
# optional APK install (-r, keeps data), and logcat buffer clear.
#
# Usage: see proof/README.md or run with --help.

set -u
# Deliberately no `set -e`: one page failing should not abort the rest.
# Every step checks its result and records failures for the summary.

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
PAGES_DIR=$(cd "$SCRIPT_DIR/../test-pages" && pwd)
PACKAGE="com.crabbyfiles.browser"
ACTIVITY="$PACKAGE/.MainActivity"

APK=""
OUT_DIR=""
PORT=8765
SERIAL=""
PAGES="counter dom-append style-change input-echo list-render tabs timer layout"
LOAD_WAIT=4          # seconds to wait after launch/confirm before screenshot
TAP_WAIT=1           # seconds to wait after a tap
TIMER_WAIT=4         # extra seconds between timer screenshots
INPUT_TEXT="hello"   # text typed on input-echo
# Default tap point (device pixels). Override per page with env vars, e.g.
#   TAP_COUNTER="540 900" TAP_TABS="540 800" ./razr-proof.sh ...
# or globally with --tap "X Y". Coordinates depend on device resolution and
# where the rendered button lands; check the *-before.png screenshots.
TAP_X=540
TAP_Y=900
CONFIRM_DIALOG=1

usage() {
    cat <<'EOF'
Usage: razr-proof.sh [options]

Options:
  --apk PATH        APK to install first (adb install -r). Optional;
                    without it the already-installed app is used.
  --out DIR         Output directory for screenshots/logcat
                    (default: ./proof-out-<timestamp> next to this script).
  --port N          Local HTTP port, also forwarded via adb reverse
                    (default: 8765).
  --serial SERIAL   adb device serial (default: the only attached device).
  --pages "A B C"   Space-separated page names without .html
                    (default: all eight test pages).
  --tap "X Y"       Default tap coordinates in device pixels
                    (default: "540 900"). Per-page override via env:
                    TAP_COUNTER, TAP_DOM_APPEND, TAP_STYLE_CHANGE,
                    TAP_INPUT_ECHO, TAP_TABS, TAP_LAYOUT, each "X Y".
  --load-wait N     Seconds to wait for page load (default: 4).
  --input-text STR  Text typed on input-echo (default: hello).
  --no-confirm      Do not auto-tap the app's "Open link" dialog.
  -h, --help        This help.

Prerequisites: adb and python3 on PATH, device attached and unlocked,
USB/wireless debugging authorized. See proof/README.md.
EOF
}

die() { echo "error: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
    case "$1" in
        --apk)        [ $# -ge 2 ] || die "--apk needs a path"; APK=$2; shift 2 ;;
        --out)        [ $# -ge 2 ] || die "--out needs a directory"; OUT_DIR=$2; shift 2 ;;
        --port)       [ $# -ge 2 ] || die "--port needs a number"; PORT=$2; shift 2 ;;
        --serial)     [ $# -ge 2 ] || die "--serial needs a value"; SERIAL=$2; shift 2 ;;
        --pages)      [ $# -ge 2 ] || die "--pages needs a list"; PAGES=$2; shift 2 ;;
        --tap)        [ $# -ge 2 ] || die "--tap needs \"X Y\""; TAP_X=${2%% *}; TAP_Y=${2##* }; shift 2 ;;
        --load-wait)  [ $# -ge 2 ] || die "--load-wait needs seconds"; LOAD_WAIT=$2; shift 2 ;;
        --input-text) [ $# -ge 2 ] || die "--input-text needs a value"; INPUT_TEXT=$2; shift 2 ;;
        --no-confirm) CONFIRM_DIALOG=0; shift ;;
        -h|--help)    usage; exit 0 ;;
        *)            die "unknown option: $1 (try --help)" ;;
    esac
done

case "$PORT" in *[!0-9]*|'') die "--port must be a number, got: $PORT" ;; esac
case "$TAP_X" in *[!0-9]*|'') die "tap X must be a number, got: $TAP_X" ;; esac
case "$TAP_Y" in *[!0-9]*|'') die "tap Y must be a number, got: $TAP_Y" ;; esac
[ -d "$PAGES_DIR" ] || die "test-pages directory not found: $PAGES_DIR"
command -v adb >/dev/null 2>&1 || die "adb not found on PATH"
command -v python3 >/dev/null 2>&1 || die "python3 not found on PATH"
if [ -n "$APK" ] && [ ! -f "$APK" ]; then die "APK not found: $APK"; fi
for page in $PAGES; do
    [ -f "$PAGES_DIR/$page.html" ] || die "test page not found: $PAGES_DIR/$page.html"
done

if [ -z "$OUT_DIR" ]; then
    OUT_DIR="$SCRIPT_DIR/proof-out-$(date +%Y%m%d-%H%M%S)"
fi
mkdir -p "$OUT_DIR" || die "cannot create output directory: $OUT_DIR"
OUT_DIR=$(cd "$OUT_DIR" && pwd)

ADB="adb"
[ -n "$SERIAL" ] && ADB="adb -s $SERIAL"

# --- device check -----------------------------------------------------------
state=$($ADB get-state 2>/dev/null) || die "no device reachable via adb (check cable/debugging authorization)"
[ "$state" = "device" ] || die "adb device state is '$state', expected 'device'"
echo "device: $($ADB shell getprop ro.product.model 2>/dev/null | tr -d '\r') (state: $state)"
echo "output: $OUT_DIR"

# Wake the screen; the device must already be unlocked by hand.
$ADB shell input keyevent KEYCODE_WAKEUP >/dev/null 2>&1 || true

# --- optional install -------------------------------------------------------
if [ -n "$APK" ]; then
    echo "installing $APK ..."
    $ADB install -r "$APK" || die "adb install failed for $APK"
fi
$ADB shell pm path "$PACKAGE" >/dev/null 2>&1 \
    || die "$PACKAGE is not installed; pass --apk or install it first"

# --- HTTP server + adb reverse ----------------------------------------------
SERVER_PID=""
cleanup() {
    if [ -n "$SERVER_PID" ]; then kill "$SERVER_PID" 2>/dev/null || true; fi
    $ADB reverse --remove "tcp:$PORT" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "$PAGES_DIR" \
    >"$OUT_DIR/http-server.log" 2>&1 &
SERVER_PID=$!
sleep 1
kill -0 "$SERVER_PID" 2>/dev/null \
    || die "HTTP server failed to start on port $PORT (see $OUT_DIR/http-server.log)"
$ADB reverse "tcp:$PORT" "tcp:$PORT" >/dev/null \
    || die "adb reverse tcp:$PORT failed"
echo "serving $PAGES_DIR on http://127.0.0.1:$PORT/ (forwarded to device)"

$ADB logcat -c >/dev/null 2>&1 || true

FAILURES=""

note_failure() { FAILURES="$FAILURES
  - $1"; echo "FAIL: $1" >&2; }

screenshot() { # $1 = file name under OUT_DIR
    if $ADB exec-out screencap -p >"$OUT_DIR/$1" 2>/dev/null && [ -s "$OUT_DIR/$1" ]; then
        echo "  screenshot: $1"
    else
        note_failure "screencap failed or empty: $1"
    fi
}

# The app confirms before opening http/private links from other apps
# ("Open link from another app?" dialog, positive button "Open"). The dialog
# is native UI, so uiautomator can find it even though the rendered page
# (Canvas) is invisible to it. Tap the center of the "Open" button if found.
confirm_dialog() {
    [ "$CONFIRM_DIALOG" = 1 ] || return 0
    $ADB shell uiautomator dump /sdcard/crabby-window-dump.xml >/dev/null 2>&1 || return 0
    coords=$($ADB exec-out cat /sdcard/crabby-window-dump.xml 2>/dev/null | python3 -c '
import re, sys
xml = sys.stdin.read()
for m in re.finditer(r"text=\"Open\"[^>]*bounds=\"\[(\d+),(\d+)\]\[(\d+),(\d+)\]\"", xml):
    x1, y1, x2, y2 = (int(v) for v in m.groups())
    print((x1 + x2) // 2, (y1 + y2) // 2)
    break
' 2>/dev/null)
    if [ -n "$coords" ]; then
        echo "  confirming open-link dialog at $coords"
        # shellcheck disable=SC2086
        $ADB shell input tap $coords >/dev/null 2>&1 || true
        sleep 1
    fi
}

tap_for_page() { # echoes "X Y" for page $1, env override or default
    var="TAP_$(printf '%s' "$1" | tr 'a-z-' 'A-Z_')"
    eval "val=\${$var:-}"
    if [ -n "$val" ]; then printf '%s' "$val"; else printf '%s %s' "$TAP_X" "$TAP_Y"; fi
}

tap_page() { # $1 = page name; taps its configured point
    coords=$(tap_for_page "$1")
    echo "  tap $coords"
    # shellcheck disable=SC2086
    $ADB shell input tap $coords >/dev/null 2>&1 \
        || note_failure "tap failed on $1"
    sleep "$TAP_WAIT"
}

for page in $PAGES; do
    url="http://127.0.0.1:$PORT/$page.html"
    echo "== $page: $url"
    if ! $ADB shell am start -a android.intent.action.VIEW -d "$url" \
            -n "$ACTIVITY" >/dev/null 2>&1; then
        note_failure "am start failed for $page"
        continue
    fi
    sleep 2
    confirm_dialog
    sleep "$LOAD_WAIT"
    screenshot "$page-before.png"

    case "$page" in
        counter|dom-append)
            # Three taps: PASS marker appears at count/items >= 3.
            tap_page "$page"; tap_page "$page"; tap_page "$page"
            ;;
        style-change|tabs|layout)
            tap_page "$page"
            ;;
        input-echo)
            tap_page "$page"   # focus the text field
            # adb input text: escape spaces as %s.
            text_escaped=$(printf '%s' "$INPUT_TEXT" | sed 's/ /%s/g')
            $ADB shell input text "$text_escaped" >/dev/null 2>&1 \
                || note_failure "input text failed on $page"
            sleep "$TAP_WAIT"
            ;;
        timer)
            echo "  waiting ${TIMER_WAIT}s for ticks"
            sleep "$TIMER_WAIT"
            ;;
        list-render)
            : # load-time render only; before/after should both show PASS
            ;;
        *)
            tap_page "$page"
            ;;
    esac
    screenshot "$page-after.png"
done

# --- crash check --------------------------------------------------------------
$ADB logcat -d >"$OUT_DIR/logcat.txt" 2>/dev/null || true
crashes=""
if [ -s "$OUT_DIR/logcat.txt" ]; then
    crashes=$(grep -E "FATAL EXCEPTION|AndroidRuntime.*$PACKAGE|Process: $PACKAGE.*died" \
        "$OUT_DIR/logcat.txt" || true)
fi
if [ -n "$crashes" ]; then
    note_failure "possible crash in logcat (see $OUT_DIR/logcat.txt): $crashes"
else
    echo "logcat: no FATAL EXCEPTION for $PACKAGE found"
fi

echo
echo "screenshots and logs in: $OUT_DIR"
ls -1 "$OUT_DIR"
if [ -n "$FAILURES" ]; then
    echo "failures:$FAILURES" >&2
    exit 1
fi
echo "harness completed without harness-level failures."
echo "Now inspect the *-after.png screenshots for each page's PASS marker."
