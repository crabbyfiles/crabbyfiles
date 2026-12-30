//! X11/EWMH **read-only** window listing: the first real
//! compositor channel for the WM model.
//!
//! On Linux this opens the X display (direct libX11 FFI, the
//! same approach as the platform crate; no new dependencies,
//! no C code of ours) and reads the EWMH root properties a
//! window manager publishes: `_NET_CLIENT_LIST` (falling back
//! to `_NET_CLIENT_LIST_STACKING` order when present),
//! `_NET_ACTIVE_WINDOW`, `_NET_CURRENT_DESKTOP`,
//! `_NET_NUMBER_OF_DESKTOPS`, `_NET_DESKTOP_NAMES`,
//! `_NET_WORKAREA`, `_NET_SUPPORTED` and
//! `_NET_SUPPORTING_WM_CHECK`, plus per-window `_NET_WM_NAME`
//! (fallback `WM_NAME`), `WM_CLASS`, `_NET_WM_DESKTOP`,
//! `_NET_WM_STATE`, `_NET_WM_PID`, `WM_STATE` and geometry.
//!
//! It never writes a property, never sends a client message
//! and never moves/closes/focuses anything: listing only.
//! Control (`_NET_MOVERESIZE_WINDOW`, `_NET_CLOSE_WINDOW`, …)
//! stays model-only until a later, separately gated step.
//! On a bare X server with no EWMH window manager (e.g. Xvfb)
//! the snapshot honestly reports `supported: false` and an
//! empty window list instead of inventing windows. On
//! non-Linux hosts [`list_windows`] returns an error naming
//! the platform path (Win32 / macOS Accessibility), it does
//! not pretend.
//!
//! Wayland has no equivalent generic list by design; see
//! `docs/WINDOW_MANAGEMENT.md` for the
//! `wlr-foreign-toplevel-management` / `ext-workspace` path.

use crate::model::{Geo, Wm};

/// Cap on windows read from one EWMH snapshot; each entry
/// costs ~9 property reads, so the client list itself must
/// be bounded, not just each property.
pub const MAX_EWMH_WINDOWS: usize = 1024;
/// Cap on `_NET_WM_STATE` atoms resolved per window (each
/// is an XGetAtomName round-trip).
pub const MAX_STATE_ATOMS: usize = 64;
/// Cap on `_NET_WM_STATE` values scanned per window for
/// the flag set / atom names. A real state list holds a
/// handful of atoms; a longer list is corrupt/hostile and
/// its tail establishes nothing.
pub const MAX_STATE_VALUES: usize = 1024;
/// Cap on one property read (accumulated across chunks);
/// a hostile/buggy WM must not make us allocate unbounded
/// memory, including by mutating the property between
/// chunks so every chunk promises a fresh tail.
pub const MAX_PROP_BYTES: usize = 1 << 20;
/// Cap on chunks per property read. Each request asks for
/// 64 KiB, so a stable property at the byte cap needs 16
/// chunks; 64 leaves headroom for short reads while a
/// property that keeps shifting under the offset (never
/// converging) is refused instead of looped on.
pub const MAX_PROP_CHUNKS: usize = 64;
/// Aggregate property-payload budget for one snapshot
/// (root + every window). Per-property caps alone allow
/// ~1024 windows x ~9 properties x 1 MiB of reading; past
/// this budget the snapshot refuses whole (`supported:
/// false`, no windows) rather than serving a partial list
/// that sync would treat as the WM's truth and delete the
/// unmentioned windows.
pub const MAX_SNAPSHOT_PROP_BYTES: usize = 16 << 20;
/// Aggregate `XGetAtomName` budget for `_NET_WM_STATE`
/// names in one snapshot (display only; flags come from
/// the atom set and are unaffected when names run out).
pub const MAX_SNAPSHOT_STATE_NAMES: usize = 4096;

/// Whether one more property chunk may be accumulated:
/// the chunk count, the accumulated wire bytes, and the
/// promised tail (`bytes_after`) must all stay inside the
/// caps. Checking only `chunk + bytes_after` per chunk
/// (the old rule) let a mutating property accumulate
/// without limit, each chunk re-promising a bounded tail.
pub fn prop_chunk_ok(
    chunks_so_far: usize,
    accumulated_bytes: usize,
    chunk_bytes: usize,
    bytes_after: usize,
) -> bool {
    chunks_so_far < MAX_PROP_CHUNKS
        && accumulated_bytes
            .checked_add(chunk_bytes)
            .and_then(|total| total.checked_add(bytes_after))
            .is_some_and(|total| total <= MAX_PROP_BYTES)
}

/// The `_NET_WM_STATE` flag set among `known` atoms.
/// wm8: scan every value once (the property is already
/// byte-capped upstream), inserting only known atoms, so
/// the set stays tiny. The old first-[`MAX_STATE_VALUES`]
/// prefix reported a HIDDEN/FULLSCREEN atom past the cap
/// as affirmatively not-minimized/not-fullscreen, and
/// sync could then focus a hidden window. (Atom *name*
/// resolution for display stays capped separately.)
pub fn state_flag_set(values: &[u64], known: &[u64]) -> std::collections::HashSet<u64> {
    // wm9: a format-32 property holds at most
    // MAX_PROP_BYTES/4 values; a longer forged slice is
    // not scanned whole.
    values
        .iter()
        .take(MAX_PROP_BYTES / 4)
        .filter(|v| known.contains(v))
        .copied()
        .collect()
}

/// One real window as published by the X11 window manager.
#[derive(Clone, PartialEq)]
pub struct EwmhWindow {
    /// X window id (also the model id after [`sync_into`]).
    pub id: u64,
    pub title: String,
    /// `WM_CLASS` class part (fallback: instance, else empty).
    pub app: String,
    /// Desktop index when known. `None` with
    /// `sticky: true` = all desktops
    /// (`_NET_WM_DESKTOP == 0xFFFFFFFF`); `None` with
    /// `sticky: false` = desktop unknown (property absent
    /// or corrupt) — absent is never sticky.
    pub desktop: Option<usize>,
    /// True only for the real sticky value `0xFFFFFFFF`.
    pub sticky: bool,
    pub pid: Option<u32>,
    /// Absolute geometry on the root window, when readable.
    pub rect: Option<Geo>,
    pub minimized: bool,
    pub maximized: bool,
    pub fullscreen: bool,
    pub always_on_top: bool,
    /// `_NET_WM_STATE_DEMANDS_ATTENTION`.
    pub urgent: bool,
    /// Raw `_NET_WM_STATE` atom names, for honest display.
    pub state_atoms: Vec<String>,
    /// ICCCM `WM_STATE` first value when recorded and
    /// plausible: 0 = WithdrawnState, 1 = NormalState,
    /// 3 = IconicState. `None` = absent/corrupt, which
    /// establishes nothing either way.
    pub wm_state: Option<u32>,
}

/// A point-in-time EWMH readout of one X screen.
#[derive(Clone, PartialEq)]
pub struct EwmhSnapshot {
    pub display: String,
    /// True when an EWMH WM answered (`_NET_SUPPORTED` or a
    /// client list present). False on a bare X server.
    pub supported: bool,
    /// `_NET_WM_NAME` of the `_NET_SUPPORTING_WM_CHECK` window.
    pub wm_name: Option<String>,
    pub active_window: Option<u64>,
    pub current_desktop: Option<usize>,
    /// `_NET_NUMBER_OF_DESKTOPS` when present and
    /// plausible; `None` = absent/corrupt, never a
    /// fabricated 1.
    pub desktop_count: Option<usize>,
    pub desktop_names: Vec<String>,
    /// One work area per desktop (`_NET_WORKAREA` quads).
    pub workareas: Vec<Geo>,
    /// Bottom-to-top stacking order when the WM publishes it.
    pub windows: Vec<EwmhWindow>,
}

impl std::fmt::Debug for EwmhWindow {
    /// wm9: title/app are user content (the foreground
    /// seam publishes app only, never title); a stray
    /// `{:?}` in a log must not leak either, nor forged
    /// state-atom strings. Ids/flags/geometry stay.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EwmhWindow")
            .field("id", &self.id)
            .field("title", &"<redacted>")
            .field("app", &"<redacted>")
            .field("desktop", &self.desktop)
            .field("sticky", &self.sticky)
            .field("pid", &self.pid)
            .field("rect", &self.rect)
            .field("minimized", &self.minimized)
            .field("maximized", &self.maximized)
            .field("fullscreen", &self.fullscreen)
            .field("always_on_top", &self.always_on_top)
            .field("urgent", &self.urgent)
            .field("state_atoms", &self.state_atoms.len())
            .field("wm_state", &self.wm_state)
            .finish()
    }
}

impl std::fmt::Debug for EwmhSnapshot {
    /// wm9: display/WM/desktop names are host- or
    /// client-controlled text; redact them like titles.
    /// Windows debug through the redacting impl above.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EwmhSnapshot")
            .field("display", &"<redacted>")
            .field("supported", &self.supported)
            .field("wm_name", &self.wm_name.as_ref().map(|_| "<redacted>"))
            .field("active_window", &self.active_window)
            .field("current_desktop", &self.current_desktop)
            .field("desktop_count", &self.desktop_count)
            .field("desktop_names", &self.desktop_names.len())
            .field("workareas", &self.workareas)
            .field("windows", &self.windows)
            .finish()
    }
}

impl EwmhSnapshot {
    /// One-line honest summary for status bars / CLI headers.
    pub fn summary(&self) -> String {
        // Display and WM name are client-controlled text:
        // sanitise before they reach a terminal/status line.
        let display = crate::shell::sanitize_display_text(&self.display, 64);
        if !self.supported {
            return format!("X11 {display}: no EWMH window manager answered (model only)");
        }
        format!(
            "X11 {}: {} window(s), {} desktop(s), current {}, WM {}",
            display,
            self.windows.len(),
            self.desktop_count
                .filter(|n| (1..=64).contains(n))
                .map(|n| n.to_string())
                .unwrap_or_else(|| "?".into()),
            self.current_desktop
                .filter(|d| {
                    self.desktop_count
                        .is_some_and(|n| (1..=64).contains(&n) && *d < n)
                })
                .map(|d| d.saturating_add(1).to_string())
                .unwrap_or_else(|| "?".into()),
            crate::shell::sanitize_display_text(self.wm_name.as_deref().unwrap_or("unknown"), 64),
        )
    }
}

// ---------- pure property parsers (unit-tested) ----------

/// `_NET_CLIENT_LIST` WINDOW[] -> ids, zeroes dropped,
/// duplicates removed keeping first (stacking) occurrence.
pub fn parse_client_list(values: &[u32]) -> Vec<u64> {
    // Hash-set dedupe: the property is WM/client-controlled
    // and can hold ~10^5 ids; a linear `contains` scan per
    // id was quadratic on hostile data.
    let mut seen = std::collections::HashSet::new();
    let mut out: Vec<u64> = Vec::new();
    for v in values.iter().take(MAX_PROP_BYTES / 4) {
        // Aggregate cap: per-window reads follow this list,
        // so an uncapped list is an amplification vector.
        if out.len() >= MAX_EWMH_WINDOWS {
            break;
        }
        let id = u64::from(*v);
        if id != 0 && seen.insert(id) {
            out.push(id);
        }
    }
    out
}

/// Merge `_NET_CLIENT_LIST_STACKING` and
/// `_NET_CLIENT_LIST`: stacking order for the windows it
/// lists, then client-list windows it omitted, appended
/// in client-list order. An empty (or absent) stacking
/// list must never override a non-empty client list, and
/// a subset stacking list must not drop the rest.
/// Zeroes dropped, duplicates removed, capped.
/// True when the merged client lists name more unique
/// windows than [`MAX_EWMH_WINDOWS`] (wm5): the merged
/// list is then a partial prefix, and a snapshot built
/// from it must not sync/control/publish as complete
/// truth. Scan is bounded by the property caps upstream;
/// counting stops at cap+1 unique ids.
pub fn client_lists_truncated(stacking: Option<&[u32]>, plain: Option<&[u32]>) -> bool {
    let mut seen = std::collections::HashSet::new();
    for list in [stacking, plain].into_iter().flatten() {
        for v in list.iter().take(MAX_PROP_BYTES / 4) {
            let id = u64::from(*v);
            if id != 0 && seen.insert(id) && seen.len() > MAX_EWMH_WINDOWS {
                return true;
            }
        }
    }
    false
}

/// True when the client lists are complete enough to sync
/// from: the plain `_NET_CLIENT_LIST` was actually read
/// (`Some`, possibly empty — the legit no-windows case)
/// and the merged unique count is within the cap. wm8: a
/// corrupt/absent plain list collapsed to empty, so a
/// stacking subset (or supported atoms / an active window
/// alone) produced a `supported` snapshot whose sync
/// close-deleted every unmentioned model window. Stacking
/// is order-only and may be absent/corrupt; plain is the
/// authoritative set and may not.
pub fn client_lists_complete(stacking: Option<&[u32]>, plain: Option<&[u32]>) -> bool {
    plain.is_some() && !client_lists_truncated(stacking, plain)
}

pub fn merge_client_lists(stacking: Option<&[u32]>, plain: Option<&[u32]>) -> Vec<u64> {
    let mut seen = std::collections::HashSet::new();
    let mut out: Vec<u64> = Vec::new();
    for list in [stacking, plain].into_iter().flatten() {
        for v in list.iter().take(MAX_PROP_BYTES / 4) {
            if out.len() >= MAX_EWMH_WINDOWS {
                return out;
            }
            let id = u64::from(*v);
            if id != 0 && seen.insert(id) {
                out.push(id);
            }
        }
    }
    out
}

/// Whether an EWMH WM answered. Evidence, any one of:
/// `_NET_SUPPORTED` as a format-32 atom list containing
/// at least one plausible atom (nonzero, within the
/// 32-bit atom space); a client list (either property)
/// naming at least one nonzero window; or a nonzero
/// `_NET_ACTIVE_WINDOW`. A present-but-empty client list
/// (or `[0]`) is **not** proof of a WM: any client can
/// plant an empty root property on a bare X server, and
/// treating it as a WM made sync delete every model
/// window against an empty "truth". A real WM with no
/// windows still publishes `_NET_SUPPORTED`.
pub fn ewmh_supported(
    supported: Option<(i32, &[u64])>,
    plain: Option<&[u32]>,
    stacking: Option<&[u32]>,
    active_window: Option<u64>,
) -> bool {
    if active_window.is_some_and(|id| id != 0) {
        return true;
    }
    // Bounded scans: a plausible atom / nonzero id past
    // the cap is not needed as evidence.
    let list_evidence = [plain, stacking]
        .into_iter()
        .flatten()
        .any(|list| list.iter().take(MAX_EWMH_WINDOWS).any(|id| *id != 0));
    if list_evidence {
        return true;
    }
    match supported {
        Some((32, atoms)) => atoms
            .iter()
            .take(4096)
            .any(|a| *a != 0 && *a <= u64::from(u32::MAX)),
        _ => false,
    }
}

/// `_NET_SUPPORTING_WM_CHECK` verification: the check
/// window's own `_NET_SUPPORTING_WM_CHECK` must point
/// back at itself before its `_NET_WM_NAME` is trusted
/// as the WM name (EWMH spec). Anything else — absent,
/// zero, or pointing elsewhere — is unverified.
pub fn supporting_wm_verified(check: u64, self_reference: Option<u64>) -> bool {
    check != 0 && self_reference == Some(check)
}

/// `_NET_WM_DESKTOP`: 0xFFFFFFFF = sticky/all desktops.
/// Outer `None` = value out of range for `count` desktops.
pub fn desktop_of(value: u32, count: usize) -> Option<Option<usize>> {
    match value {
        0xFFFF_FFFF => Some(None),
        // A zero count fabricates no desktop (proof149).
        v if count > 0 && (v as usize) < count => Some(Some(v as usize)),
        _ => None,
    }
}

/// Resolve a window's `(desktop, sticky)` from its raw
/// `_NET_WM_DESKTOP` value. Sticky is only the real
/// `0xFFFFFFFF` value: an absent property is an unknown
/// desktop, not sticky, and an out-of-range value is
/// corrupt/unknown, never remapped onto the current
/// desktop at read time (placement fallback is the sync
/// layer's explicit choice; identity checks must see the
/// unknown). With an unknown desktop count a plausible
/// index (< 64) is kept as-is rather than fabricated
/// away.
pub fn resolve_desktop(value: Option<u32>, count: Option<usize>) -> (Option<usize>, bool) {
    match value {
        None => (None, false),
        Some(0xFFFF_FFFF) => (None, true),
        Some(v) => {
            let v = v as usize;
            let plausible = match count {
                Some(n) => v < n,
                None => v < 64,
            };
            if plausible {
                (Some(v), false)
            } else {
                (None, false)
            }
        }
    }
}

/// Plausible `_NET_NUMBER_OF_DESKTOPS`: absent, zero, or
/// implausibly large is unknown (`None`), never clamped
/// into a fabricated count.
pub fn desktop_count_of(value: Option<u32>) -> Option<usize> {
    value.map(|n| n as usize).filter(|n| (1..=64).contains(n))
}

/// `_NET_DESKTOP_NAMES`: NUL-separated UTF-8, trailing NUL
/// optional. Invalid UTF-8 is lossy, never a panic.
fn clean_prop_text(part: &[u8], max_chars: usize) -> String {
    // Hostile WM/app strings: strip control + format/bidi/tag
    // characters and cap length before they reach the model.
    // wm9: bound the lossy decode itself (a 1 MiB property
    // was copied whole to keep at most `max_chars` chars),
    // with the same scan budget sanitize_display_text uses.
    // A multi-byte char cut by the budget is dropped whole,
    // never lossy-replaced into the label.
    let budget = max_chars.saturating_mul(32).saturating_add(1024);
    let mut slice = &part[..part.len().min(budget)];
    if part.len() > slice.len() {
        if let Err(e) = std::str::from_utf8(slice) {
            if e.error_len().is_none() {
                slice = &slice[..e.valid_up_to()];
            }
        }
    }
    String::from_utf8_lossy(slice)
        .chars()
        // Canonical extended set (proof105): the narrower list
        // missed Hangul/Khmer fillers, Mongolian separators,
        // deprecated formats, braille blank and shorthand/
        // musical format controls in desktop/WM_CLASS names.
        .filter(|c| !c.is_control() && !crate::rules::is_format_char(*c))
        .take(max_chars)
        .collect()
}

pub fn parse_desktop_names(bytes: &[u8]) -> Vec<String> {
    // Bounded scan/count/length, and an interior empty name
    // ends the list: names after a hole would shift desktops.
    // Count cap is the model's workspace cap; per-name cap
    // and format-char stripping are clean_prop_text's.
    let mut names: Vec<String> = Vec::new();
    let capped: Vec<u8> = bytes.iter().take(64 * 65).copied().collect();
    for part in capped.split(|b| *b == 0) {
        if part.is_empty() || names.len() >= crate::model::MAX_WORKSPACES {
            break;
        }
        names.push(clean_prop_text(part, 64));
    }
    // A name that cleans to empty (all format chars) is a
    // hole too: drop it and everything after it would have
    // shifted, so truncate at the first empty cleaned name.
    if let Some(pos) = names.iter().position(|n| n.is_empty()) {
        names.truncate(pos);
    }
    names
}

/// `WM_CLASS`: "instance\0class\0". Returns (instance, class).
pub fn parse_wm_class(bytes: &[u8]) -> (String, String) {
    // Exactly instance\0class\0 (trailing NUL optional in
    // practice, a third segment is not WM_CLASS shape).
    // wm7: at most 4 segments are ever inspected; a NUL flood
    // in the 1 MiB property must not allocate a Vec per segment.
    let parts: Vec<&[u8]> = bytes.split(|b| *b == 0).take(4).collect();
    let shape_ok = parts.len() == 2 || (parts.len() == 3 && parts[2].is_empty());
    if !shape_ok {
        return (String::new(), String::new());
    }
    (
        clean_prop_text(parts[0], 128),
        clean_prop_text(parts[1], 128),
    )
}

/// `_NET_WORKAREA`: (x, y, width, height) cardinal quads.
/// A trailing partial quad is dropped, not guessed.
pub fn parse_workareas(values: &[u32]) -> Vec<Geo> {
    // Positional data: an invalid quad refuses the whole
    // property. Dropping it shifted every later desktop's
    // workarea into the previous desktop's slot.
    // A trailing partial quad is dropped (it shifts
    // nothing); an invalid complete quad refuses all.
    let mut out = Vec::new();
    // At most 64 desktops exist in this model; quads past
    // that are never scanned or stored.
    for q in values.chunks_exact(4).take(64) {
        let (Ok(x), Ok(y), Ok(w), Ok(h)) = (
            i32::try_from(q[0]),
            i32::try_from(q[1]),
            i32::try_from(q[2]),
            i32::try_from(q[3]),
        ) else {
            return Vec::new();
        };
        // wm8: origins/dims are unsigned cardinals, so the
        // `try_from` above already refuses the i32::MIN bit
        // pattern (0x8000_0000) and every value past i32::MAX;
        // x/y/w/h are therefore non-negative here. Range-check
        // directly instead of `abs()`: `i32::MIN.abs()` panics
        // in debug and wraps negative in release, which would
        // pass an `abs() > cap` test if the decode ever became
        // a signed cast.
        if w == 0 || h == 0 || w > 65_536 || h > 65_536 || x > 65_536 || y > 65_536 {
            return Vec::new();
        }
        out.push(Geo::new(x, y, w, h));
    }
    out
}

/// Decode a format-32 property payload as cardinals. Xlib
/// returns format-32 data as `c_ulong` array regardless of
/// the wire size, so callers pass already-widened values.
/// Fallible cardinal decode: `None` when any value exceeds
/// u32 (corrupt property), so callers can distinguish a
/// corrupt list from a legitimately empty one. Treating
/// corrupt as empty made a bad stacking list override a
/// valid client list and sync-delete every window.
pub fn cardinals_checked(values: &[u64]) -> Option<Vec<u32>> {
    // wm9: longer than any format-32 property can be is
    // corrupt, not an allocation request.
    if values.len() > MAX_PROP_BYTES / 4 {
        return None;
    }
    values.iter().map(|v| u32::try_from(*v).ok()).collect()
}

/// A single-cardinal property (`_NET_ACTIVE_WINDOW`,
/// `_NET_CURRENT_DESKTOP`, `_NET_WM_PID`, ...): exactly
/// one value. wm9: extra values are a corrupt shape, not
/// a list whose first entry wins — a planted tail must
/// not let the head masquerade as a well-formed readout.
pub fn single_cardinal(values: &[u32]) -> Option<u32> {
    match values {
        [only] => Some(*only),
        _ => None,
    }
}

/// A display name this reader will hand to `XOpenDisplay`
/// and store in a snapshot: bounded, no whitespace/control/
/// format characters. wm9: the raw `$DISPLAY`/override was
/// echoed unbounded into the open error (log injection /
/// secret-shaped values) and stored verbatim. Grammar
/// beyond this (host:display[.screen], unix/:0, [::1]:0)
/// is Xlib's to judge; this only refuses what no real
/// display name contains.
pub fn valid_display_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name
            .chars()
            .all(|c| !c.is_whitespace() && !c.is_control() && !crate::rules::is_format_char(c))
}

/// The honest refusal snapshot: no WM answered (or the
/// readout was incomplete/over budget), so no windows,
/// active id, desktops or WM name are served at all.
pub fn unsupported_snapshot(display: &str) -> EwmhSnapshot {
    EwmhSnapshot {
        display: display.to_string(),
        supported: false,
        wm_name: None,
        active_window: None,
        current_desktop: None,
        desktop_count: None,
        desktop_names: Vec::new(),
        workareas: Vec::new(),
        windows: Vec::new(),
    }
}

pub fn cardinals(values: &[u64]) -> Vec<u32> {
    if values.len() > MAX_PROP_BYTES / 4 {
        return Vec::new();
    }
    // Never truncate, and never compact: a value above u32
    // would alias another id, and dropping it shifts every
    // later positional value into the wrong slot. The whole
    // property refuses.
    values
        .iter()
        .map(|v| u32::try_from(*v).ok())
        .collect::<Option<Vec<_>>>()
        .unwrap_or_default()
}

/// Chunked property-read pinning: the first chunk pins
/// `(actual_type, actual_format)`; a later chunk with a
/// different type/format is a corrupt reply and the whole
/// property is refused, never returned as a partial
/// value masquerading as complete. Formats other than
/// 8/16/32 are refused outright.
pub fn pin_chunk(
    pinned: Option<(u64, i32)>,
    actual_type: u64,
    actual_format: i32,
) -> Option<(u64, i32)> {
    if actual_type == 0 || !matches!(actual_format, 8 | 16 | 32) {
        return None;
    }
    match pinned {
        None => Some((actual_type, actual_format)),
        Some(pin) if pin == (actual_type, actual_format) => Some(pin),
        Some(_) => None,
    }
}

// ---------- model sync ----------

/// Replace the model's window/workspace view with a real
/// EWMH snapshot. This is the single-source bridge the shell
/// uses: real windows keep their X ids as model ids, sticky
/// windows stay sticky, minimized/maximized/fullscreen/
/// always-on-top/urgent map onto the model state machine,
/// and focus follows `_NET_ACTIVE_WINDOW`.
///
/// Workspaces only ever grow/rename here (a shrinking desktop
/// count never deletes a model workspace that might hold
/// state); windows absent from the snapshot are removed,
/// because the snapshot is the WM's own truth. Placement is
/// Floating: we did not tile these windows, the host WM did
/// whatever it did, and the model must not claim otherwise.
pub fn sync_into(wm: &mut Wm, snap: &EwmhSnapshot) {
    // No EWMH WM answered: the snapshot establishes nothing,
    // so it must not import windows or grow workspaces
    // (proof13). The model stays exactly as it was.
    if !snap.supported {
        return;
    }
    if wm.workspaces.is_empty() {
        return;
    }
    // An over-cap snapshot is partial truth (wm5):
    // syncing its prefix would delete every model window
    // past the cap. Refuse whole, like duplicate ids.
    if snap.windows.len() > MAX_EWMH_WINDOWS {
        return;
    }
    // wm9: a forged model far past every real cap (restore
    // caps windows at 1024) must not make sync scan/close
    // quadratically; refuse whole like an over-cap snapshot.
    if wm.windows.len() > crate::shell::MAX_SHELL_SCAN
        || wm.workspaces.len() > crate::shell::MAX_SHELL_SCAN
        || wm.monitors.len() > crate::shell::MAX_SHELL_SCAN
        // chief1141: forged MRU/z lists were uncapped;
        // every stale close_window retains over both, so
        // a million-entry list made sync quadratic in it.
        || wm.mru.len() > crate::shell::MAX_SHELL_SCAN
        || wm.z_order.len() > crate::shell::MAX_SHELL_SCAN
    {
        return;
    }
    // wm9: a desktop count outside the plausible range the
    // reader itself enforces (1..=64) is corrupt/unknown,
    // however it was forged into the snapshot.
    let desktop_count = snap.desktop_count.filter(|n| (1..=64).contains(n));
    let windows = &snap.windows[..];
    // Duplicate or zero window ids are ambiguous identity
    // evidence (proof16): refuse the whole sync rather
    // than letting the last copy win and take focus.
    {
        let mut ids: std::collections::HashSet<u64> = std::collections::HashSet::new();
        for w in windows {
            if w.id == 0 || !ids.insert(w.id) {
                return;
            }
        }
    }
    // Unknown desktop count (absent/corrupt): keep the
    // existing workspaces exactly — do not fabricate a
    // one-desktop session, grow/rename from untrusted
    // names, or remap every window onto workspace 0.
    if let Some(count) = desktop_count {
        let want = count.clamp(1, crate::model::MAX_WORKSPACES);
        while wm.workspaces.len() < want {
            let n = wm.workspaces.len() + 1;
            if wm.create_workspace(&n.to_string()).is_err() {
                break;
            }
        }
        // Cap the forged-names scan at the model workspace
        // cap (a forged count/names vec must not make sync
        // walk it), and cap each name before the trim scan
        // / rename clone.
        for (i, name) in snap
            .desktop_names
            .iter()
            .enumerate()
            .take(count.min(crate::model::MAX_WORKSPACES))
        {
            if let Some(ws) = wm.workspaces.get(i) {
                let id = ws.id;
                let capped: String = name.chars().take(256).collect();
                if !capped.trim().is_empty() {
                    let _ = wm.rename_workspace(id, &capped);
                }
            }
        }
    }
    let monitor = wm.primary_monitor().map(|m| m.id).unwrap_or(0);
    if let Some(area) = snap
        .current_desktop
        .filter(|d| desktop_count.is_some_and(|n| *d < n))
        .and_then(|d| snap.workareas.get(d))
    {
        if let Some(m) = wm.monitors.iter_mut().find(|m| m.id == monitor) {
            // A forged workarea Geo is clamped to sane
            // bounds before it reaches the model.
            if area.w > 0 && area.h > 0 {
                m.work_area = Geo::new(
                    area.x.clamp(-65_536, 65_536),
                    area.y.clamp(-65_536, 65_536),
                    area.w.clamp(1, 65_536),
                    area.h.clamp(1, 65_536),
                );
            }
        }
    }
    // Current workspace: switch only on a known count with
    // a valid current desktop; otherwise keep the
    // monitor's existing workspace instead of fabricating
    // desktop 0.
    let current_id = match (desktop_count, snap.current_desktop) {
        (Some(count), Some(d)) if d < count && d < wm.workspaces.len() => {
            let id = wm.workspaces[d].id;
            let _ = wm.switch_workspace(monitor, id);
            id
        }
        _ => wm
            .primary_monitor()
            .map(|m| m.workspace)
            .filter(|id| wm.workspaces.iter().any(|w| w.id == *id))
            .unwrap_or(wm.workspaces[0].id),
    };
    let current = wm
        .workspaces
        .iter()
        .position(|w| w.id == current_id)
        .unwrap_or(0);

    let live: Vec<u64> = windows.iter().map(|w| w.id).collect();
    let live_set: std::collections::HashSet<u64> = live.iter().copied().collect();
    let stale: Vec<u64> = wm
        .windows
        .iter()
        .map(|w| w.id)
        .filter(|id| !live_set.contains(id))
        .collect();
    for id in stale {
        let _ = wm.close_window(id);
    }
    // Index once: a workspace/monitor scan per window was
    // quadratic in a forged model.
    let ws_ids: std::collections::HashSet<u64> = wm.workspaces.iter().map(|w| w.id).collect();
    let mon_ids: std::collections::HashSet<u64> = wm.monitors.iter().map(|m| m.id).collect();
    // Ids whose upsert actually landed (chief1141).
    let mut landed: std::collections::HashSet<u64> = std::collections::HashSet::new();
    for win in windows {
        // Known desktop within the existing workspaces
        // lands there; sticky/unknown/out-of-range lands
        // on the current workspace, never clamped to the
        // last one (proof18) and never remapped to 0 by
        // an unknown count.
        // wm9: with a known count, a desktop at/past it is
        // out of range even when the model happens to hold
        // extra (grow-only) workspaces it could land on.
        let ws_index = match win.desktop {
            Some(d) if d < wm.workspaces.len() && desktop_count.is_none_or(|count| d < count) => d,
            _ => current,
        };
        let ws_id = wm.workspaces[ws_index].id;
        // A record upsert would refuse whole must not retain
        // the stale existing window as synced/focused
        // (proof20): quarantine it like an absent window.
        let state_flags = [win.minimized, win.maximized, win.fullscreen]
            .iter()
            .filter(|f| **f)
            .count();
        if state_flags > 1 || ws_ids.contains(&win.id) || mon_ids.contains(&win.id) {
            let _ = wm.close_window(win.id);
            continue;
        }
        // Clone title/app capped + sanitised: a forged
        // snapshot's megabyte strings must not be cloned
        // into the model (upsert sanitises again, bounded).
        let title = crate::shell::sanitize_display_text(&win.title, 256);
        let upserted = wm.upsert_external_window(crate::model::ExternalWindow {
            id: win.id,
            title: if title.is_empty() {
                "(untitled)".to_string()
            } else {
                title
            },
            app: crate::shell::sanitize_display_text(&win.app, 128),
            workspace: ws_id,
            monitor,
            rect: win.rect,
            // True sticky only; an unknown desktop is not
            // visible-on-all-desktops.
            sticky: win.sticky && win.desktop.is_none(),
            urgent: win.urgent,
            minimized: win.minimized,
            maximized: win.maximized,
            fullscreen: win.fullscreen,
            always_on_top: win.always_on_top,
        });
        if upserted {
            landed.insert(win.id);
        } else {
            // chief1141: refusals the pre-check above does
            // not cover (ambiguous workspace/monitor, no
            // monitor, duplicate existing records, window
            // cap) left the stale twin in the model, and
            // the existence filter below then counted it
            // as synced/focusable. Quarantine it like an
            // absent window; `landed` excludes it even
            // when close refuses an ambiguous duplicate.
            let _ = wm.close_window(win.id);
        }
    }
    // Windows refused by upsert (contradictory flags, id
    // collisions) must leave no dangling z/mru/focus
    // entries (proof18): stacking/focus use only windows
    // that actually landed in the model.
    let live: Vec<u64> = live.into_iter().filter(|id| landed.contains(id)).collect();
    let live_set: std::collections::HashSet<u64> = live.iter().copied().collect();
    // Stacking: snapshot order is bottom-to-top and is the
    // whole truth, so rebuild rather than retain/sort the
    // old list: wm9, a forged z_order with millions of
    // duplicate/dead entries was scanned and kept its
    // duplicates; the rebuilt order is exactly `live`.
    wm.z_order = live.clone();
    // MRU: active first, then reverse stacking.
    let mut mru: Vec<u64> = Vec::new();
    let mut mru_set: std::collections::HashSet<u64> = std::collections::HashSet::new();
    if let Some(active) = snap.active_window.filter(|a| live_set.contains(a)) {
        mru_set.insert(active);
        mru.push(active);
    }
    for id in live.iter().rev() {
        if !mru_set.contains(id) {
            mru_set.insert(*id);
            mru.push(*id);
        }
    }
    wm.mru = mru;
    // Focus only a visible, non-minimized active window
    // (proof22): diagnose flags focused-minimized, and a
    // hidden-desktop active window is not foreground here.
    let focusable_active = snap.active_window.filter(|a| {
        live_set.contains(a)
            && wm.window(*a).is_some_and(|w| {
                w.state != crate::model::WindowState::Minimized
                    && (w.sticky || w.workspace == current_id)
            })
    });
    match focusable_active {
        Some(active) => {
            wm.focused = Some(active);
            if let Some(w) = wm.window_mut(active) {
                w.urgent = false;
            }
        }
        None => {
            // No active window published: keep a live focus
            // if we have one, else fall back to the most
            // recent non-minimized window (never dangling).
            if wm.focused.is_none_or(|f| {
                !live_set.contains(&f)
                    || wm.window(f).is_some_and(|w| {
                        w.state == crate::model::WindowState::Minimized
                            || (!w.sticky && w.workspace != current_id)
                    })
            }) {
                wm.focused = wm.mru.iter().copied().find(|id| {
                    wm.window(*id).is_some_and(|w| {
                        w.state != crate::model::WindowState::Minimized
                            && (w.sticky || w.workspace == current_id)
                    })
                });
            }
        }
    }
}

// ---------- platform entry ----------

/// List real windows from the X11/EWMH window manager.
/// `display` overrides `$DISPLAY`. Read-only; see module docs.
#[cfg(target_os = "linux")]
pub fn list_windows(display: Option<&str>) -> Result<EwmhSnapshot, String> {
    linux::list_windows(display)
}

/// Non-Linux: no EWMH; say so instead of faking a list.
#[cfg(not(target_os = "linux"))]
pub fn list_windows(_display: Option<&str>) -> Result<EwmhSnapshot, String> {
    Err("EWMH listing is X11/Linux only; this host needs the Win32 \
         EnumWindows or macOS Accessibility path (not wired, model only)"
        .into())
}

/// Linux X11 connection, shared with `ewmh_control` so a
/// control request snapshots, revalidates, and sends on
/// one connection to one resolved display.
#[cfg(target_os = "linux")]
pub(crate) mod linux {
    use super::*;
    use std::ffi::{c_char, c_int, c_long, c_uchar, c_ulong, c_void, CString};

    pub(crate) type Display = c_void;
    pub(crate) type Xid = c_ulong;
    pub(crate) type Atom = c_ulong;

    const XA_WM_NAME: Atom = 39;
    const XA_WM_CLASS: Atom = 67;
    const ANY_PROPERTY_TYPE: Atom = 0;
    const SUCCESS: c_int = 0;

    #[repr(C)]
    pub(crate) struct XErrorEvent {
        pub(crate) ty: c_int,
        pub(crate) display: *mut Display,
        pub(crate) resourceid: Xid,
        pub(crate) serial: c_ulong,
        pub(crate) error_code: c_uchar,
        pub(crate) request_code: c_uchar,
        pub(crate) minor_code: c_uchar,
    }

    #[repr(C)]
    struct XWindowAttributes {
        x: c_int,
        y: c_int,
        width: c_int,
        height: c_int,
        border_width: c_int,
        depth: c_int,
        visual: *mut c_void,
        root: Xid,
        class: c_int,
        bit_gravity: c_int,
        win_gravity: c_int,
        backing_store: c_int,
        backing_planes: c_ulong,
        backing_pixel: c_ulong,
        save_under: c_int,
        colormap: Xid,
        map_installed: c_int,
        map_state: c_int,
        all_event_masks: c_long,
        your_event_mask: c_long,
        do_not_propagate_mask: c_long,
        override_redirect: c_int,
        screen: *mut c_void,
    }

    pub(crate) type ErrorHandler =
        Option<unsafe extern "C" fn(*mut Display, *mut XErrorEvent) -> c_int>;

    #[link(name = "X11")]
    extern "C" {
        fn XOpenDisplay(name: *const c_char) -> *mut Display;
        fn XCloseDisplay(dpy: *mut Display) -> c_int;
        fn XDefaultScreen(dpy: *mut Display) -> c_int;
        fn XRootWindow(dpy: *mut Display, screen: c_int) -> Xid;
        fn XInternAtom(dpy: *mut Display, name: *const c_char, only_if_exists: c_int) -> Atom;
        fn XGetAtomName(dpy: *mut Display, atom: Atom) -> *mut c_char;
        fn XGetWindowProperty(
            dpy: *mut Display,
            w: Xid,
            property: Atom,
            offset: c_long,
            length: c_long,
            delete: c_int,
            req_type: Atom,
            actual_type: *mut Atom,
            actual_format: *mut c_int,
            nitems: *mut c_ulong,
            bytes_after: *mut c_ulong,
            prop: *mut *mut u8,
        ) -> c_int;
        fn XGetWindowAttributes(dpy: *mut Display, w: Xid, attrs: *mut XWindowAttributes) -> c_int;
        fn XTranslateCoordinates(
            dpy: *mut Display,
            src: Xid,
            dest: Xid,
            src_x: c_int,
            src_y: c_int,
            dest_x: *mut c_int,
            dest_y: *mut c_int,
            child: *mut Xid,
        ) -> c_int;
        fn XSetErrorHandler(handler: ErrorHandler) -> ErrorHandler;
        fn XSync(dpy: *mut Display, discard: c_int) -> c_int;
        fn XFree(data: *mut c_void) -> c_int;
    }

    /// Install an X error handler, returning the previous
    /// one. Shared with `ewmh_control` so the extern is
    /// declared exactly once.
    pub(crate) fn set_error_handler(handler: ErrorHandler) -> ErrorHandler {
        unsafe { XSetErrorHandler(handler) }
    }

    pub(crate) fn sync_display(dpy: *mut Display) {
        unsafe { XSync(dpy, 0) };
    }

    /// Windows can vanish between the client list and the
    /// per-window reads; the default X error handler would
    /// kill the process on BadWindow. Swallow errors for the
    /// duration of the listing, then restore the old handler.
    unsafe extern "C" fn ignore_errors(_dpy: *mut Display, _ev: *mut XErrorEvent) -> c_int {
        0
    }

    pub(crate) struct Conn {
        dpy: *mut Display,
        root: Xid,
        previous_handler: ErrorHandler,
        /// Total property payload bytes read on this
        /// connection, for the snapshot aggregate budget.
        prop_bytes: std::cell::Cell<usize>,
    }

    impl Drop for Conn {
        fn drop(&mut self) {
            unsafe {
                XSync(self.dpy, 0);
                XSetErrorHandler(self.previous_handler);
                XCloseDisplay(self.dpy);
            }
        }
    }

    impl Conn {
        pub(crate) fn dpy(&self) -> *mut Display {
            self.dpy
        }

        pub(crate) fn root(&self) -> Xid {
            self.root
        }

        /// Intern only if the atom already exists (0 when
        /// it does not): read paths must not create atoms.
        pub(crate) fn atom(&self, name: &str) -> Atom {
            let Ok(c) = CString::new(name) else { return 0 };
            unsafe { XInternAtom(self.dpy, c.as_ptr(), 1) }
        }

        /// Intern, creating the atom if needed (send path:
        /// the message type must exist for the WM to
        /// recognise it).
        pub(crate) fn atom_create(&self, name: &str) -> Atom {
            let Ok(c) = CString::new(name) else { return 0 };
            unsafe { XInternAtom(self.dpy, c.as_ptr(), 0) }
        }

        /// Raw property payload: (format, bytes for format 8,
        /// widened values for format 16/32).
        pub(crate) fn prop(&self, win: Xid, atom: Atom) -> Option<(c_int, Vec<u8>, Vec<u64>)> {
            if atom == 0 || win == 0 {
                return None;
            }
            let mut offset: c_long = 0;
            let mut bytes: Vec<u8> = Vec::new();
            let mut values: Vec<u64> = Vec::new();
            // First chunk pins (type, format); a later chunk
            // that disagrees refuses the whole property
            // instead of returning a partial value as if
            // complete.
            let mut pinned: Option<(u64, c_int)> = None;
            // Accumulated across chunks: a property mutated
            // between chunks must not re-promise a fresh
            // bounded tail forever (non-termination /
            // unbounded accumulation).
            let mut accumulated_bytes: usize = 0;
            let mut chunks: usize = 0;
            loop {
                let mut actual_type: Atom = 0;
                let mut actual_format: c_int = 0;
                let mut nitems: c_ulong = 0;
                let mut bytes_after: c_ulong = 0;
                let mut prop: *mut u8 = std::ptr::null_mut();
                // length is in 32-bit units.
                let rc = unsafe {
                    XGetWindowProperty(
                        self.dpy,
                        win,
                        atom,
                        offset,
                        16_384,
                        0,
                        ANY_PROPERTY_TYPE,
                        &mut actual_type,
                        &mut actual_format,
                        &mut nitems,
                        &mut bytes_after,
                        &mut prop,
                    )
                };
                if rc != SUCCESS {
                    if !prop.is_null() {
                        unsafe { XFree(prop.cast()) };
                    }
                    return None;
                }
                pinned = match pin_chunk(pinned, actual_type as u64, actual_format) {
                    Some(pin) => Some(pin),
                    None => {
                        if !prop.is_null() {
                            unsafe { XFree(prop.cast()) };
                        }
                        return None;
                    }
                };
                let n = nitems as usize;
                let item_bytes = match actual_format {
                    8 => 1usize,
                    16 => 2,
                    _ => 4,
                };
                let chunk_bytes = n.saturating_mul(item_bytes);
                // Aggregate accounting counts even a refused
                // chunk: the reading work already happened.
                self.prop_bytes
                    .set(self.prop_bytes.get().saturating_add(chunk_bytes));
                // Refuse before accumulating past the caps:
                // chunk count, accumulated bytes/values, and
                // the promised tail all bounded together.
                let values_ok = actual_format == 8
                    || values
                        .len()
                        .checked_add(n)
                        .is_some_and(|total| total <= MAX_PROP_BYTES);
                if !values_ok
                    || (n > 0 && prop.is_null())
                    || !prop_chunk_ok(chunks, accumulated_bytes, chunk_bytes, bytes_after as usize)
                {
                    if !prop.is_null() {
                        unsafe { XFree(prop.cast()) };
                    }
                    return None;
                }
                chunks += 1;
                accumulated_bytes += chunk_bytes;
                if !prop.is_null() && n > 0 {
                    unsafe {
                        match actual_format {
                            8 => bytes.extend_from_slice(std::slice::from_raw_parts(prop, n)),
                            16 => {
                                let p = prop.cast::<u16>();
                                values.extend((0..n).map(|i| u64::from(*p.add(i))));
                            }
                            32 => {
                                let p = prop.cast::<c_ulong>();
                                values.extend((0..n).map(|i| *p.add(i) as u64));
                            }
                            _ => {}
                        }
                        XFree(prop.cast());
                    }
                }
                let got = n * item_bytes;
                if bytes_after == 0 {
                    break;
                }
                if got == 0 {
                    // More bytes promised but none delivered:
                    // a partial value is not authoritative
                    // (a partial client list sync-deleted the
                    // windows it failed to mention). Refuse.
                    return None;
                }
                offset += (got / 4).max(1) as c_long;
            }
            let (_, format_out) = pinned?;
            Some((format_out, bytes, values))
        }

        pub(crate) fn cardinals_prop(&self, win: Xid, name: &str) -> Option<Vec<u32>> {
            // Format must be exactly 32: a format-8/16 reply
            // decoded as cardinals invents ids/desktops.
            let (format, _, values) = self.prop(win, self.atom(name))?;
            if format != 32 {
                return None;
            }
            cardinals_checked(&values)
        }

        pub(crate) fn text_prop(&self, win: Xid, name: &str) -> Option<String> {
            let (format, bytes, _) = self.prop(win, self.atom(name))?;
            if format != 8 {
                return None;
            }
            // Titles/WM name are client-controlled: strip
            // control/format chars and cap before storage,
            // like WM_CLASS/desktop names already were.
            let s = clean_prop_text(&bytes, 256);
            (!s.is_empty()).then_some(s)
        }

        /// `WM_CLASS` class (fallback instance, else
        /// empty), format-8 only. Shared with the control
        /// path's target-identity revalidation.
        pub(crate) fn wm_class(&self, win: Xid) -> String {
            match self.prop(win, XA_WM_CLASS) {
                Some((8, bytes, _)) => {
                    // wm6: class only; instance is not identity.
                    let (_instance, class) = parse_wm_class(&bytes);
                    class
                }
                _ => String::new(),
            }
        }

        pub(crate) fn atom_name(&self, atom: Atom) -> Option<String> {
            if atom == 0 {
                return None;
            }
            unsafe {
                let p = XGetAtomName(self.dpy, atom);
                if p.is_null() {
                    return None;
                }
                // wm9: clean from a bounded slice of the
                // C string; never copy a server-controlled
                // name whole to keep 128 chars of it.
                let bytes = std::ffi::CStr::from_ptr(p).to_bytes();
                let cleaned = clean_prop_text(bytes, 128);
                XFree(p.cast());
                Some(cleaned)
            }
        }

        fn geometry(&self, win: Xid) -> Option<Geo> {
            let mut attrs: XWindowAttributes = unsafe { std::mem::zeroed() };
            let rc = unsafe { XGetWindowAttributes(self.dpy, win, &mut attrs) };
            if rc == 0 || attrs.width <= 0 || attrs.height <= 0 {
                return None;
            }
            let (mut ax, mut ay) = (attrs.x, attrs.y);
            let mut child: Xid = 0;
            let ok = unsafe {
                XTranslateCoordinates(self.dpy, win, self.root, 0, 0, &mut ax, &mut ay, &mut child)
            };
            if ok == 0 {
                ax = attrs.x;
                ay = attrs.y;
            }
            // wm7: hostile geometry must not enter the model at
            // i32 extremes; implausible rects are no readout.
            let rect = Geo::new(ax, ay, attrs.width, attrs.height);
            rect.is_plausible().then_some(rect)
        }
    }

    pub fn list_windows(display: Option<&str>) -> Result<EwmhSnapshot, String> {
        let (conn, display_name) = open(display)?;
        Ok(snapshot(&conn, &display_name))
    }

    /// Resolve the display name once and open one
    /// connection to it.
    pub(crate) fn open(display: Option<&str>) -> Result<(Conn, String), String> {
        let display_name = display
            .map(str::to_string)
            .or_else(|| std::env::var("DISPLAY").ok())
            .filter(|d| !d.is_empty())
            .ok_or("no X11 display: $DISPLAY is unset (model only)")?;
        if !valid_display_name(&display_name) {
            // Never echo the rejected value: it is
            // environment/caller-controlled text.
            return Err("invalid X11 display name (model only)".into());
        }
        let c_name = CString::new(display_name.clone())
            .map_err(|_| "display name contains a NUL byte".to_string())?;
        let dpy = unsafe { XOpenDisplay(c_name.as_ptr()) };
        if dpy.is_null() {
            return Err("cannot open X11 display (model only)".into());
        }
        let previous_handler = unsafe { XSetErrorHandler(Some(ignore_errors)) };
        let root = unsafe {
            let screen = XDefaultScreen(dpy);
            XRootWindow(dpy, screen)
        };
        let conn = Conn {
            dpy,
            root,
            previous_handler,
            prop_bytes: std::cell::Cell::new(0),
        };
        Ok((conn, display_name))
    }

    /// Read one snapshot on an open connection.
    pub(crate) fn snapshot(conn: &Conn, display_name: &str) -> EwmhSnapshot {
        let root = conn.root;
        let supported_prop = conn.prop(root, conn.atom("_NET_SUPPORTED"));
        let stacking = conn.cardinals_prop(root, "_NET_CLIENT_LIST_STACKING");
        let plain = conn.cardinals_prop(root, "_NET_CLIENT_LIST");
        let client_ids = merge_client_lists(stacking.as_deref(), plain.as_deref());
        let active_window = conn
            .cardinals_prop(root, "_NET_ACTIVE_WINDOW")
            .and_then(|v| single_cardinal(&v))
            .map(u64::from)
            .filter(|id| *id != 0);
        // A client list past the window cap is partial
        // truth (wm5), and a corrupt/absent plain list is
        // not an empty desktop (wm8): report unsupported
        // rather than syncing/controlling from a subset.
        let supported = ewmh_supported(
            supported_prop
                .as_ref()
                .map(|(format, _, values)| (*format, values.as_slice())),
            plain.as_deref(),
            stacking.as_deref(),
            active_window,
        ) && client_lists_complete(stacking.as_deref(), plain.as_deref());
        if !supported {
            // wm9: refuse whole *before* per-window reads.
            // A planted client list on a bare X server (or a
            // corrupt/absent plain list) previously still
            // returned every named window's title/app/pid
            // with supported:false, contradicting the module
            // contract and leaking them to list callers.
            return unsupported_snapshot(display_name);
        }
        // An active id outside the authoritative client
        // list is stale/planted, not the foreground window.
        let active_window = active_window.filter(|id| client_ids.contains(id));

        let desktop_count = desktop_count_of(
            conn.cardinals_prop(root, "_NET_NUMBER_OF_DESKTOPS")
                .and_then(|v| single_cardinal(&v)),
        );
        let current_desktop = conn
            .cardinals_prop(root, "_NET_CURRENT_DESKTOP")
            .and_then(|v| single_cardinal(&v))
            .map(|n| n as usize)
            .filter(|n| match desktop_count {
                Some(count) => *n < count,
                None => *n < 64,
            });
        let desktop_names = match conn.prop(root, conn.atom("_NET_DESKTOP_NAMES")) {
            Some((8, bytes, _)) => parse_desktop_names(&bytes),
            _ => Vec::new(),
        };
        let workareas = conn
            .cardinals_prop(root, "_NET_WORKAREA")
            .map(|v| parse_workareas(&v))
            .unwrap_or_default();
        // Trust the WM name only when the check window's
        // own _NET_SUPPORTING_WM_CHECK points back at
        // itself; otherwise any client could plant a name.
        let wm_name = conn
            .cardinals_prop(root, "_NET_SUPPORTING_WM_CHECK")
            .and_then(|v| single_cardinal(&v))
            .map(u64::from)
            .filter(|check| {
                let self_ref = conn
                    .cardinals_prop(*check as Xid, "_NET_SUPPORTING_WM_CHECK")
                    .and_then(|v| single_cardinal(&v))
                    .map(u64::from);
                supporting_wm_verified(*check, self_ref)
            })
            .and_then(|check| conn.text_prop(check as Xid, "_NET_WM_NAME"));

        let state_atom = |name: &str| conn.atom(name);
        let hidden = state_atom("_NET_WM_STATE_HIDDEN");
        let max_v = state_atom("_NET_WM_STATE_MAXIMIZED_VERT");
        let max_h = state_atom("_NET_WM_STATE_MAXIMIZED_HORZ");
        let fullscreen = state_atom("_NET_WM_STATE_FULLSCREEN");
        let above = state_atom("_NET_WM_STATE_ABOVE");
        let demands = state_atom("_NET_WM_STATE_DEMANDS_ATTENTION");
        let wm_state_atom = state_atom("WM_STATE");

        // Aggregate budget: checked before each window (and
        // after the root reads, via the first check / the
        // empty-list case below). Past it, refuse whole:
        // `supported: false` + no windows, so sync/control/
        // foreground treat it as no readout instead of a
        // partial truth. Overshoot is at most one window's
        // capped properties.
        let mut budget_exceeded = conn.prop_bytes.get() > MAX_SNAPSHOT_PROP_BYTES;
        let mut state_names_left = MAX_SNAPSHOT_STATE_NAMES;
        let mut windows = Vec::new();
        for id in client_ids {
            if conn.prop_bytes.get() > MAX_SNAPSHOT_PROP_BYTES {
                budget_exceeded = true;
                break;
            }
            let win = id as Xid;
            let title = conn
                .text_prop(win, "_NET_WM_NAME")
                .or_else(|| match conn.prop(win, XA_WM_NAME) {
                    Some((8, bytes, _)) => Some(clean_prop_text(&bytes, 256)),
                    _ => None,
                })
                .unwrap_or_default();
            let app = conn.wm_class(win);
            let (desktop, sticky) = resolve_desktop(
                conn.cardinals_prop(win, "_NET_WM_DESKTOP")
                    .and_then(|v| single_cardinal(&v)),
                desktop_count,
            );
            let pid = conn
                .cardinals_prop(win, "_NET_WM_PID")
                .and_then(|v| single_cardinal(&v))
                .filter(|p| *p != 0);
            // _NET_WM_STATE / WM_STATE are format-32 atom/
            // cardinal lists; any other format is corrupt
            // and establishes no state.
            let state_values = match conn.prop(win, conn.atom("_NET_WM_STATE")) {
                Some((32, _, v)) => v,
                _ => Vec::new(),
            };
            // Known-atom set from one full scan; flag checks
            // are O(1), never linear scans per flag, and a
            // known atom past the old prefix cap still counts.
            let known = [
                hidden as u64,
                max_v as u64,
                max_h as u64,
                fullscreen as u64,
                above as u64,
                demands as u64,
            ];
            let state_set = state_flag_set(&state_values, &known);
            let has = |a: Atom| a != 0 && state_set.contains(&(a as u64));
            // ICCCM WM_STATE: 0 = Withdrawn, 1 = Normal,
            // 3 = Iconic (minimized). Anything else (or a
            // non-format-32 reply) is corrupt/absent: None.
            let wm_state = match conn.prop(win, wm_state_atom) {
                Some((32, _, v)) => v
                    .first()
                    .copied()
                    .filter(|state| matches!(state, 0 | 1 | 3))
                    .map(|state| state as u32),
                _ => None,
            };
            let iconic = wm_state == Some(3);
            let mut seen_atoms = std::collections::HashSet::new();
            // Charge attempts, not just successes: a list of
            // unresolvable atoms must not buy unlimited
            // XGetAtomName round-trips.
            let mut name_attempts = 0usize;
            let state_atoms: Vec<String> = state_values
                .iter()
                .take(MAX_STATE_VALUES)
                .filter(|a| **a != 0 && **a <= u64::from(u32::MAX))
                .filter(|a| seen_atoms.insert(**a))
                .take(MAX_STATE_ATOMS.min(state_names_left))
                .filter_map(|a| {
                    name_attempts += 1;
                    conn.atom_name(*a as Atom)
                })
                .map(|n| clean_prop_text(n.as_bytes(), 64))
                .collect();
            state_names_left = state_names_left.saturating_sub(name_attempts);
            windows.push(EwmhWindow {
                id,
                title,
                app,
                desktop,
                sticky,
                pid,
                rect: conn.geometry(win),
                minimized: has(hidden) || iconic,
                maximized: has(max_v) && has(max_h),
                fullscreen: has(fullscreen),
                always_on_top: has(above),
                urgent: has(demands),
                state_atoms,
                wm_state,
            });
        }

        if budget_exceeded || conn.prop_bytes.get() > MAX_SNAPSHOT_PROP_BYTES {
            // Honest refusal, not a partial window list.
            return unsupported_snapshot(display_name);
        }
        EwmhSnapshot {
            display: display_name.to_string(),
            supported,
            wm_name,
            active_window,
            current_desktop,
            desktop_count,
            desktop_names,
            workareas,
            windows,
        }
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_summary_sanitizes_and_never_overflows() {
        let mut s = snap();
        s.wm_name = Some("x\nFAKE\u{202e}\u{1b}[2J".into());
        s.display = ":99\nforged".into();
        let out = s.summary();
        assert!(
            !out.contains('\n') && !out.contains('\u{202e}') && !out.contains('\u{1b}'),
            "{out:?}"
        );
        s.current_desktop = Some(usize::MAX);
        assert!(
            s.summary().contains("current ?")
                || s.summary().contains("current 18446744073709551616")
        );
    }
    use super::*;

    fn snap() -> EwmhSnapshot {
        EwmhSnapshot {
            display: ":99".into(),
            supported: true,
            wm_name: Some("Openbox".into()),
            active_window: Some(0x200),
            current_desktop: Some(1),
            desktop_count: Some(3),
            desktop_names: vec!["Code".into(), "Web".into(), "Chat".into()],
            workareas: vec![Geo::new(0, 0, 1920, 1040); 3],
            windows: vec![
                EwmhWindow {
                    id: 0x100,
                    title: "Files".into(),
                    app: "CrabbyFiles".into(),
                    desktop: Some(0),
                    sticky: false,
                    pid: Some(42),
                    rect: Some(Geo::new(10, 10, 800, 600)),
                    minimized: false,
                    maximized: false,
                    fullscreen: false,
                    always_on_top: false,
                    urgent: true,
                    state_atoms: vec!["_NET_WM_STATE_DEMANDS_ATTENTION".into()],
                    wm_state: None,
                },
                EwmhWindow {
                    id: 0x200,
                    title: "Browser".into(),
                    app: "Firefox".into(),
                    desktop: Some(1),
                    sticky: false,
                    pid: None,
                    rect: Some(Geo::new(0, 0, 1920, 1040)),
                    minimized: false,
                    maximized: true,
                    fullscreen: false,
                    always_on_top: false,
                    urgent: false,
                    state_atoms: vec![],
                    wm_state: None,
                },
                EwmhWindow {
                    id: 0x300,
                    title: String::new(),
                    app: String::new(),
                    desktop: None,
                    sticky: true,
                    pid: None,
                    rect: None,
                    minimized: true,
                    maximized: false,
                    fullscreen: false,
                    always_on_top: true,
                    urgent: false,
                    state_atoms: vec![],
                    wm_state: None,
                },
            ],
        }
    }

    #[test]
    fn parsers_are_exact() {
        assert_eq!(parse_client_list(&[10, 0, 20, 10]), vec![10, 20]);
        assert_eq!(desktop_of(0xFFFF_FFFF, 4), Some(None));
        assert_eq!(desktop_of(2, 4), Some(Some(2)));
        assert_eq!(desktop_of(7, 4), None);
        assert_eq!(
            parse_desktop_names(b"Code\0Web\0"),
            vec!["Code".to_string(), "Web".to_string()]
        );
        assert!(parse_desktop_names(b"").is_empty());
        assert_eq!(
            parse_wm_class(b"firefox\0Firefox\0"),
            ("firefox".to_string(), "Firefox".to_string())
        );
        assert_eq!(parse_wm_class(b"only\0"), ("only".into(), String::new()));
        assert_eq!(
            parse_workareas(&[0, 0, 1920, 1040, 5]),
            vec![Geo::new(0, 0, 1920, 1040)]
        );
        assert_eq!(cardinals(&[1, 0xFFFF_FFFF]), vec![1, 0xFFFF_FFFF]);
    }

    #[test]
    fn sync_into_model_is_single_source() {
        let mut wm = crate::model::demo_wm();
        sync_into(&mut wm, &snap());
        // Demo windows are gone; exactly the real ones remain.
        assert_eq!(wm.windows.len(), 3);
        assert_eq!(wm.workspaces.len(), 4, "grow-only: demo had 4");
        assert_eq!(wm.workspaces[1].name, "Web");
        assert_eq!(wm.focused, Some(0x200));
        assert_eq!(wm.mru.first(), Some(&0x200));
        let sticky = wm.window(0x300).unwrap();
        assert!(sticky.sticky);
        assert_eq!(sticky.title, "(untitled)");
        assert_eq!(sticky.state, crate::model::WindowState::Minimized);
        assert!(sticky.always_on_top);
        assert!(wm.window(0x100).unwrap().urgent);
        assert_eq!(
            wm.window(0x200).unwrap().state,
            crate::model::WindowState::Maximized
        );
        // Current desktop is index 1 on the primary monitor.
        let mon = wm.primary_monitor().unwrap();
        assert_eq!(mon.workspace, wm.workspaces[1].id);
        // Re-sync with a window closed: it disappears, focus
        // repairs to a survivor instead of dangling.
        let mut next = snap();
        next.windows.retain(|w| w.id != 0x200);
        next.active_window = None;
        sync_into(&mut wm, &next);
        assert_eq!(wm.windows.len(), 2);
        // Survivors are hidden-desktop and minimized-sticky:
        // focus repairs to none, never to an invisible or
        // minimized window (proof22).
        assert_eq!(wm.focused, None);
    }

    #[test]
    fn unsupported_snapshot_says_model_only() {
        let mut s = snap();
        s.supported = false;
        s.windows.clear();
        assert!(s.summary().contains("model only"));
        assert!(snap().summary().contains("Openbox"));
    }

    /// Live check, opt-in: point CRABBY_WM_EWMH_DISPLAY at an
    /// X server (Xvfb is enough for the unsupported path) and
    /// this asserts the reader opens it without panicking.
    #[test]
    fn live_display_when_requested() {
        let Ok(display) = std::env::var("CRABBY_WM_EWMH_DISPLAY") else {
            return;
        };
        let snap = list_windows(Some(&display)).expect("open test display");
        assert_eq!(snap.display, display);
        assert!(snap.desktop_count.is_none_or(|n| n >= 1));
    }
    #[test]
    fn proof62_cardinals_workareas_names_fail_closed() {
        // >u32 must not truncate into a different window id.
        assert!(cardinals(&[0x1_0000_0001, 7]).is_empty());
        // Workarea dims/origins beyond i32 must not wrap negative.
        assert!(parse_workareas(&[0, 0, 0xFFFF_FFFF, 100]).is_empty());
        assert!(parse_workareas(&[0x8000_0000, 0, 100, 100]).is_empty());
        assert!(parse_workareas(&[0, 0, 0, 100]).is_empty());
        // Format/bidi chars stripped; oversized name lists capped.
        assert_eq!(
            parse_desktop_names("A\u{202e}B\0".as_bytes()),
            vec!["AB".to_string()]
        );
        assert!(parse_desktop_names(&vec![b'a'; 100_000])
            .iter()
            .all(|n| n.chars().count() <= 64));
        // Format chars stripped from a well-shaped pair; a
        // third segment is not WM_CLASS shape and refuses whole.
        assert_eq!(
            parse_wm_class("a\u{200b}b\0C\u{feff}d\0".as_bytes()),
            ("ab".into(), "Cd".into())
        );
        assert_eq!(
            parse_wm_class("a\u{200b}b\0C\u{feff}d\0extra\0".as_bytes()),
            (String::new(), String::new())
        );
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    #[test]
    fn invalid_desktop_is_not_sticky() {
        assert_eq!(resolve_desktop(Some(0xFFFF_FFFF), Some(4)), (None, true));
        // Absent property: unknown desktop, NOT sticky.
        assert_eq!(resolve_desktop(None, Some(4)), (None, false));
        assert_eq!(resolve_desktop(Some(2), Some(4)), (Some(2), false));
        // Out of range: unknown, never sticky and never
        // remapped onto the current desktop at read time.
        assert_eq!(resolve_desktop(Some(7), Some(4)), (None, false));
    }
}

#[cfg(test)]
mod proof10_tests {
    use super::*;
    #[test]
    fn proof10_cardinals_no_truncation_alias() {
        assert_eq!(cardinals(&[1, 0xFFFF_FFFF]), vec![1, 0xFFFF_FFFF]);
        // A value above u32 must not wrap into another window id.
        assert_eq!(cardinals(&[0x1_0000_0001]), Vec::<u32>::new());
        assert!(
            cardinals(&[7, 0x1_0000_0000, 9]).is_empty(),
            "positional shift"
        );
    }
    #[test]
    fn proof10_workareas_and_names_bounded() {
        // Width/height that wrap negative as i32 are not a workarea.
        assert!(parse_workareas(&[0, 0, 0xFFFF_FFFF, 1040]).is_empty());
        assert!(parse_workareas(&[0x8000_0000, 0, 1920, 1040]).is_empty());
        assert_eq!(parse_workareas(&[0, 0, 1920, 1040]).len(), 1);
        // Interior empty desktop names and unbounded floods.
        assert_eq!(
            parse_desktop_names(b"Code\0\0Web\0"),
            vec!["Code".to_string()]
        );
        let flood = vec![b'x'; 100_000];
        let names = parse_desktop_names(&flood);
        assert!(names.iter().all(|n| n.len() <= 256), "unbounded name kept");
        // WM_CLASS with a third segment is not instance/class.
        assert_eq!(
            parse_wm_class(b"a\0B\0evil\0"),
            (String::new(), String::new())
        );
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[test]
    fn proof12_positional_properties_never_shift() {
        assert!(
            cardinals(&[4_294_967_296, 2]).is_empty(),
            "invalid cardinal shifted later values"
        );
        assert_eq!(cardinals(&[7, 9]), vec![7, 9]);
        assert!(
            parse_workareas(&[0, 0, 0, 1040, 1920, 0, 1920, 1040]).is_empty(),
            "invalid quad shifted desktop 1 into slot 0"
        );
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_unsupported_snapshot_never_syncs() {
        let mut wm = Wm::new();
        let snap = EwmhSnapshot {
            display: ":99".into(),
            supported: false,
            wm_name: None,
            active_window: Some(0x200),
            current_desktop: Some(3),
            desktop_count: Some(4),
            desktop_names: vec![],
            workareas: vec![],
            windows: vec![EwmhWindow {
                id: 0x200,
                title: "Forged".into(),
                app: "Firefox".into(),
                desktop: Some(99),
                sticky: false,
                pid: None,
                rect: None,
                minimized: false,
                maximized: false,
                fullscreen: false,
                always_on_top: false,
                urgent: false,
                state_atoms: vec![],
                wm_state: None,
            }],
        };
        sync_into(&mut wm, &snap);
        assert!(
            wm.windows.is_empty(),
            "unsupported snapshot imported windows"
        );
        assert_eq!(
            wm.workspaces.len(),
            1,
            "unsupported snapshot grew workspaces"
        );
    }
}

#[cfg(test)]
mod proof16_tests {
    use super::*;

    #[test]
    fn proof16_sync_duplicate_window_ids_refused_whole() {
        let mut wm = Wm::default();
        let before_windows = wm.windows.len();
        let before_workspaces = wm.workspaces.len();
        let win = |title: &str| EwmhWindow {
            id: 0x100,
            title: title.into(),
            app: "App".into(),
            desktop: Some(0),
            sticky: false,
            pid: None,
            rect: None,
            minimized: false,
            maximized: false,
            fullscreen: false,
            always_on_top: false,
            urgent: false,
            state_atoms: vec![],
            wm_state: None,
        };
        let snap = EwmhSnapshot {
            display: ":99".into(),
            supported: true,
            wm_name: Some("Openbox".into()),
            active_window: Some(0x100),
            current_desktop: Some(0),
            desktop_count: Some(3),
            desktop_names: vec!["Code".into()],
            workareas: vec![],
            windows: vec![win("First"), win("Second")],
        };
        sync_into(&mut wm, &snap);
        assert_eq!(
            wm.windows.len(),
            before_windows,
            "duplicate-id sync mutated model"
        );
        assert_eq!(
            wm.workspaces.len(),
            before_workspaces,
            "duplicate-id sync grew workspaces"
        );
    }
}

#[cfg(test)]
mod proof18_tests {
    use super::*;

    fn win(id: u64, desktop: Option<usize>) -> EwmhWindow {
        EwmhWindow {
            id,
            title: format!("w{id}"),
            app: "app".into(),
            desktop,
            sticky: false,
            pid: None,
            rect: None,
            minimized: false,
            maximized: false,
            fullscreen: false,
            always_on_top: false,
            urgent: false,
            state_atoms: Vec::new(),
            wm_state: None,
        }
    }

    fn snap(windows: Vec<EwmhWindow>) -> EwmhSnapshot {
        EwmhSnapshot {
            display: ":0".into(),
            supported: true,
            wm_name: None,
            active_window: None,
            current_desktop: Some(0),
            desktop_count: Some(2),
            desktop_names: vec!["one".into(), "two".into()],
            workareas: Vec::new(),
            windows,
        }
    }

    #[test]
    fn proof18_sync_refused_window_leaves_no_dangling_focus_mru_z() {
        let mut bad = win(101, Some(0));
        bad.minimized = true;
        bad.maximized = true;
        bad.fullscreen = true;
        let mut s = snap(vec![bad, win(102, Some(0))]);
        s.active_window = Some(101);
        let mut wm = Wm::new();
        sync_into(&mut wm, &s);
        assert!(wm.window(101).is_none(), "contradictory window imported");
        assert_ne!(wm.focused, Some(101), "dangling focus on refused window");
        assert!(!wm.mru.contains(&101), "dangling mru: {:?}", wm.mru);
        assert!(!wm.z_order.contains(&101), "dangling z: {:?}", wm.z_order);
    }

    #[test]
    fn proof18_sync_out_of_range_desktop_lands_on_current_not_last() {
        let s = snap(vec![win(101, Some(99))]);
        let mut wm = Wm::new();
        sync_into(&mut wm, &s);
        let w = wm.window(101).expect("window imported");
        assert_eq!(
            w.workspace, wm.workspaces[0].id,
            "out-of-range desktop clamped to last workspace"
        );
    }

    #[test]
    fn proof18_desktop_names_control_only_name_does_not_shift() {
        let names = parse_desktop_names(b"one\0\x01\x02\0three\0");
        assert_eq!(names, vec!["one".to_string()], "{names:?}");
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_sync_refused_existing_window_not_retained_focused() {
        fn win(id: u64) -> EwmhWindow {
            EwmhWindow {
                id,
                title: format!("w{id}"),
                app: "app".into(),
                desktop: Some(0),
                sticky: false,
                pid: None,
                rect: None,
                minimized: false,
                maximized: true,
                fullscreen: false,
                always_on_top: false,
                urgent: false,
                state_atoms: Vec::new(),
                wm_state: None,
            }
        }
        fn snap(windows: Vec<EwmhWindow>) -> EwmhSnapshot {
            EwmhSnapshot {
                display: ":0".into(),
                supported: true,
                wm_name: None,
                active_window: Some(0x200),
                current_desktop: Some(0),
                desktop_count: Some(1),
                desktop_names: vec!["one".into()],
                workareas: Vec::new(),
                windows,
            }
        }
        let mut wm = Wm::new();
        sync_into(&mut wm, &snap(vec![win(0x200)]));
        assert_eq!(wm.focused, Some(0x200));
        let mut bad = win(0x200);
        bad.minimized = true;
        bad.title = "New".into();
        sync_into(&mut wm, &snap(vec![bad]));
        assert!(
            wm.window(0x200).is_none(),
            "refused record retained stale window"
        );
        assert_ne!(wm.focused, Some(0x200));
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_sync_minimized_active_window_not_focused() {
        let mut wm = crate::model::demo_wm();
        let snap = EwmhSnapshot {
            display: ":0".into(),
            supported: true,
            wm_name: None,
            active_window: Some(42),
            current_desktop: Some(0),
            desktop_count: Some(1),
            desktop_names: vec![],
            workareas: vec![],
            windows: vec![EwmhWindow {
                id: 42,
                title: "t".into(),
                app: "App".into(),
                desktop: Some(0),
                sticky: false,
                pid: None,
                rect: Some(Geo::new(0, 0, 800, 600)),
                minimized: true,
                maximized: false,
                fullscreen: false,
                always_on_top: false,
                urgent: false,
                state_atoms: vec![],
                wm_state: None,
            }],
        };
        sync_into(&mut wm, &snap);
        assert_ne!(wm.focused, Some(42), "focused minimized window");
    }
}

#[cfg(test)]
mod proof105_tests {
    use super::*;
    #[test]
    fn proof105_clean_prop_text_canonical_set() {
        // Narrower list missed Hangul/Khmer fillers, Mongolian
        // separators, deprecated formats, braille blank and
        // shorthand/musical format controls.
        let raw =
            "Wo\u{115f}rk\u{17b4}\u{180b}\u{206a}\u{2800}\u{3164}\u{ffa0}\u{1bca0}\u{1d173}\0";
        assert_eq!(
            parse_desktop_names(raw.as_bytes()),
            vec!["Work".to_string()]
        );
        let (inst, class) = parse_wm_class("fi\u{180f}re\0Fire\u{1bca1}fox\0".as_bytes());
        assert_eq!((inst.as_str(), class.as_str()), ("fire", "Firefox"));
    }
}

#[cfg(test)]
mod proof149_tests {
    use super::*;
    #[test]
    fn proof149_desktop_count_zero_fabricates_nothing() {
        // Pins: sticky and in-range desktops with a real count.
        assert_eq!(desktop_of(0xFFFF_FFFF, 4), Some(None));
        assert_eq!(desktop_of(0, 4), Some(Some(0)));
        // A zero desktop count is corrupt/absent, not a
        // one-desktop session: desktop 0 must not be minted,
        // and the current-desktop fallback must not invent it.
        assert_eq!(desktop_of(0, 0), None);
        // Absent/corrupt count is unknown, not 1.
        assert_eq!(desktop_count_of(None), None);
        assert_eq!(desktop_count_of(Some(0)), None);
        assert_eq!(desktop_count_of(Some(10_000)), None);
        assert_eq!(desktop_count_of(Some(4)), Some(4));
        // With an unknown count a plausible index is kept,
        // an implausible one is unknown.
        assert_eq!(resolve_desktop(Some(0), None), (Some(0), false));
        assert_eq!(resolve_desktop(Some(7), None), (Some(7), false));
        assert_eq!(resolve_desktop(Some(10_000), None), (None, false));
        // Sticky stays sticky even with no count.
        assert_eq!(desktop_of(0xFFFF_FFFF, 0), Some(None));
        assert_eq!(resolve_desktop(Some(0xFFFF_FFFF), None), (None, true));
    }
}

#[cfg(test)]
mod wm2_tests {
    use super::*;
    #[test]
    fn corrupt_cardinals_distinguished_from_empty() {
        assert_eq!(cardinals_checked(&[]), Some(vec![]));
        assert_eq!(cardinals_checked(&[1, u64::from(u32::MAX) + 1]), None);
    }
    #[test]
    fn client_list_capped() {
        let v: Vec<u32> = (1..=5000).collect();
        assert_eq!(parse_client_list(&v).len(), MAX_EWMH_WINDOWS);
    }
}

#[cfg(test)]
mod wm3_tests {
    use super::*;

    fn win(id: u64, desktop: Option<usize>, sticky: bool) -> EwmhWindow {
        EwmhWindow {
            id,
            title: format!("w{id}"),
            app: "app".into(),
            desktop,
            sticky,
            pid: None,
            rect: None,
            minimized: false,
            maximized: false,
            fullscreen: false,
            always_on_top: false,
            urgent: false,
            state_atoms: Vec::new(),
            wm_state: None,
        }
    }

    fn snap(windows: Vec<EwmhWindow>) -> EwmhSnapshot {
        EwmhSnapshot {
            display: ":0".into(),
            supported: true,
            wm_name: None,
            active_window: None,
            current_desktop: Some(0),
            desktop_count: Some(2),
            desktop_names: vec!["one".into(), "two".into()],
            workareas: Vec::new(),
            windows,
        }
    }

    #[test]
    fn empty_or_subset_stacking_never_drops_client_windows() {
        // Empty stacking + non-empty client list.
        assert_eq!(merge_client_lists(Some(&[]), Some(&[10, 20])), vec![10, 20]);
        // Subset stacking: stacking order first, unlisted
        // client windows appended in client order.
        assert_eq!(
            merge_client_lists(Some(&[20]), Some(&[10, 20, 30])),
            vec![20, 10, 30]
        );
        // Stacking-only and plain-only still work; zeroes
        // and duplicates dropped.
        assert_eq!(merge_client_lists(Some(&[0, 5, 5]), None), vec![5]);
        assert_eq!(merge_client_lists(None, Some(&[7])), vec![7]);
        assert!(merge_client_lists(None, None).is_empty());
    }

    #[test]
    fn supported_needs_format32_plausible_atoms_or_client_list() {
        // Format-16 / [0] / empty alone: not supported.
        assert!(!ewmh_supported(Some((16, &[5])), None, None, None));
        assert!(!ewmh_supported(Some((32, &[0])), None, None, None));
        assert!(!ewmh_supported(Some((32, &[])), None, None, None));
        assert!(!ewmh_supported(None, None, None, None));
        assert!(!ewmh_supported(Some((8, &[5])), None, None, None));
        // Plausible format-32 atoms, or a client list.
        assert!(ewmh_supported(Some((32, &[0, 5])), None, None, None));
        assert!(ewmh_supported(None, Some(&[7]), None, None));
        assert!(ewmh_supported(Some((16, &[5])), None, Some(&[7]), None));
    }

    #[test]
    fn empty_client_list_is_not_proof_of_a_wm() {
        // Present-but-empty (or all-zero) lists alone: a
        // planted root property on a bare server.
        assert!(!ewmh_supported(None, Some(&[]), None, None));
        assert!(!ewmh_supported(None, None, Some(&[]), None));
        assert!(!ewmh_supported(None, Some(&[0, 0]), Some(&[0]), None));
        assert!(!ewmh_supported(None, Some(&[]), Some(&[]), Some(0)));
        // Empty list + supported atoms / active window: a
        // real WM with no windows.
        assert!(ewmh_supported(Some((32, &[5])), Some(&[]), None, None));
        assert!(ewmh_supported(None, Some(&[]), None, Some(0x200)));
    }

    #[test]
    fn prop_chunks_cap_accumulation_and_iterations() {
        // Stable property at the cap, in 64 KiB chunks.
        assert!(prop_chunk_ok(0, 0, 65_536, MAX_PROP_BYTES - 65_536));
        assert!(prop_chunk_ok(15, MAX_PROP_BYTES - 65_536, 65_536, 0));
        // Mutating property: each chunk re-promises a tail
        // that fit on its own, but accumulated + chunk +
        // tail past the cap refuses.
        assert!(!prop_chunk_ok(1, 65_536, 65_536, MAX_PROP_BYTES - 65_536));
        assert!(!prop_chunk_ok(0, 0, MAX_PROP_BYTES + 1, 0));
        assert!(!prop_chunk_ok(0, usize::MAX, 1, 0));
        // Iteration cap: tiny chunks cannot loop forever
        // under the byte cap.
        assert!(prop_chunk_ok(MAX_PROP_CHUNKS - 1, 0, 4, 4));
        assert!(!prop_chunk_ok(MAX_PROP_CHUNKS, 0, 4, 4));
    }

    #[test]
    fn state_flag_set_caps_scan() {
        // wm8: a known atom past the old prefix cap counts;
        // unknown atoms never enter the set however many.
        let mut values = vec![7u64; MAX_STATE_VALUES];
        values.push(9);
        let set = state_flag_set(&values, &[7, 9]);
        assert!(set.contains(&7));
        assert!(set.contains(&9), "known tail atom must establish its flag");
        assert_eq!(state_flag_set(&[1, 1, 2], &[1, 2]).len(), 2);
        assert!(state_flag_set(&[5, 6, 7], &[9]).is_empty());
    }

    #[test]
    fn chunk_type_format_pinned() {
        let pin = pin_chunk(None, 31, 32).unwrap();
        assert_eq!(pin_chunk(Some(pin), 31, 32), Some(pin));
        // Type or format drift mid-property refuses.
        assert_eq!(pin_chunk(Some(pin), 4, 32), None);
        assert_eq!(pin_chunk(Some(pin), 31, 16), None);
        // Absent type / bogus format refuses outright.
        assert_eq!(pin_chunk(None, 0, 32), None);
        assert_eq!(pin_chunk(None, 31, 24), None);
    }

    #[test]
    fn supporting_wm_must_be_self_referential() {
        assert!(supporting_wm_verified(0x400, Some(0x400)));
        assert!(!supporting_wm_verified(0x400, Some(0x500)));
        assert!(!supporting_wm_verified(0x400, None));
        assert!(!supporting_wm_verified(0, Some(0)));
    }

    #[test]
    fn unknown_count_keeps_existing_workspaces_and_windows() {
        let mut wm = crate::model::demo_wm();
        let before_names: Vec<String> = wm.workspaces.iter().map(|w| w.name.clone()).collect();
        let before_current = wm.primary_monitor().unwrap().workspace;
        let mut s = snap(vec![win(101, Some(1), false), win(102, None, false)]);
        s.desktop_count = None;
        s.current_desktop = None;
        s.desktop_names = vec!["Forged".into()];
        sync_into(&mut wm, &s);
        // Workspaces neither grown, shrunk, nor renamed;
        // monitor not switched to a fabricated desktop 0.
        assert_eq!(wm.workspaces.len(), before_names.len());
        let after_names: Vec<String> = wm.workspaces.iter().map(|w| w.name.clone()).collect();
        assert_eq!(after_names, before_names);
        assert_eq!(wm.primary_monitor().unwrap().workspace, before_current);
        // Known-desktop window keeps its workspace; the
        // unknown-desktop window is not sticky.
        assert_eq!(wm.window(101).unwrap().workspace, wm.workspaces[1].id);
        assert!(!wm.window(102).unwrap().sticky);
    }

    #[test]
    fn sync_caps_windows_and_clamps_forged_workarea() {
        let windows: Vec<EwmhWindow> = (1..=2000).map(|i| win(i, Some(0), false)).collect();
        let mut s = snap(windows);
        s.workareas = vec![Geo::new(i32::MAX, i32::MIN, i32::MAX, 100)];
        let mut wm = Wm::new();
        sync_into(&mut wm, &s);
        assert!(wm.windows.len() <= MAX_EWMH_WINDOWS);
        let area = wm.primary_monitor().unwrap().work_area;
        assert!(area.x.abs() <= 65_536 && area.y.abs() <= 65_536);
        assert!(area.w <= 65_536 && area.h <= 65_536);
        // Implausible workarea origins refuse the property.
        assert!(parse_workareas(&[70_000, 0, 1920, 1040]).is_empty());
    }

    #[test]
    fn sync_caps_forged_names_and_title_app_clones() {
        let mut w = win(101, Some(0), false);
        w.title = "T".repeat(100_000);
        w.app = "A".repeat(100_000);
        let mut s = snap(vec![w]);
        s.desktop_count = Some(usize::MAX);
        s.desktop_names = (0..5000).map(|i| format!("Desk{i}")).collect();
        let mut wm = Wm::new();
        sync_into(&mut wm, &s);
        assert!(wm.workspaces.len() <= crate::model::MAX_WORKSPACES);
        let imported = wm.window(101).unwrap();
        assert!(
            imported.title.chars().count() <= 257,
            "{}",
            imported.title.len()
        );
        assert!(
            imported.app.chars().count() <= 129,
            "{}",
            imported.app.len()
        );
    }
}

#[cfg(test)]
mod wm5_tests {
    use super::*;
    #[test]
    fn wm5_client_list_truncation_detected() {
        let full: Vec<u32> = (1..=MAX_EWMH_WINDOWS as u32).collect();
        assert!(!client_lists_truncated(Some(&full), None));
        let mut over = full.clone();
        over.push(999_999);
        assert!(client_lists_truncated(Some(&over), None));
        // Extra unique id only in the plain list counts too;
        // duplicates/zeroes do not.
        assert!(client_lists_truncated(Some(&full), Some(&[999_999])));
        assert!(!client_lists_truncated(Some(&full), Some(&[0, 1, 2])));
    }
    #[test]
    fn wm5_over_cap_snapshot_never_syncs() {
        let windows: Vec<EwmhWindow> = (0..=MAX_EWMH_WINDOWS as u64)
            .map(|i| EwmhWindow {
                id: 500_000 + i,
                title: String::new(),
                app: String::new(),
                desktop: Some(0),
                sticky: false,
                pid: None,
                rect: None,
                minimized: false,
                maximized: false,
                fullscreen: false,
                always_on_top: false,
                urgent: false,
                state_atoms: Vec::new(),
                wm_state: None,
            })
            .collect();
        let snap = EwmhSnapshot {
            display: ":0".into(),
            supported: true,
            wm_name: None,
            active_window: None,
            current_desktop: Some(0),
            desktop_count: Some(1),
            desktop_names: vec!["one".into()],
            workareas: Vec::new(),
            windows,
        };
        let mut wm = crate::model::demo_wm();
        let before = wm.windows.len();
        sync_into(&mut wm, &snap);
        assert_eq!(wm.windows.len(), before);
    }
}

#[cfg(test)]
mod wm7_tests {
    use super::*;
    #[test]
    fn wm7_workarea_extreme_negative_origin_refused() {
        assert!(parse_workareas(&[0x8000_0001, 0, 1920, 1040]).is_empty());
        assert!(parse_workareas(&[0, 0x8000_0001, 1920, 1040]).is_empty());
        assert_eq!(parse_workareas(&[0, 0, 1920, 1040]).len(), 1);
        // NUL-flood WM_CLASS is not a valid pair.
        let flood = vec![0u8; 100_000];
        assert_eq!(parse_wm_class(&flood), (String::new(), String::new()));
    }
}

#[cfg(test)]
mod wm8_tests {
    use super::*;
    #[test]
    fn wm8_workarea_i32_min_origin_refused() {
        // 0x8000_0000 is the i32::MIN bit pattern: it must
        // refuse on either axis (and as a dimension), never
        // reach an abs()-style check that could wrap it past
        // the cap. Boundary origins/dims still parse.
        assert!(parse_workareas(&[0x8000_0000, 0, 1920, 1040]).is_empty());
        assert!(parse_workareas(&[0, 0x8000_0000, 1920, 1040]).is_empty());
        assert!(parse_workareas(&[0, 0, 0x8000_0000, 1040]).is_empty());
        assert!(parse_workareas(&[0, 0, 1920, 0x8000_0000]).is_empty());
        assert_eq!(parse_workareas(&[65_536, 65_536, 65_536, 65_536]).len(), 1);
        assert!(parse_workareas(&[65_537, 0, 1920, 1040]).is_empty());
        assert!(parse_workareas(&[0, 65_537, 1920, 1040]).is_empty());
        // An i32::MIN quad in a later slot refuses the whole
        // positional property, not just that desktop.
        assert!(parse_workareas(&[0, 0, 1920, 1040, 0x8000_0000, 0, 1920, 1040]).is_empty());
    }
    #[test]
    fn wm8_corrupt_plain_client_list_is_not_empty_truth() {
        // Stacking subset + corrupt/absent plain: incomplete.
        assert!(!client_lists_complete(Some(&[1, 2]), None));
        assert!(!client_lists_complete(None, None));
        // Plain read (even empty) is complete; stacking may
        // be absent, it only orders the plain set.
        assert!(client_lists_complete(None, Some(&[])));
        assert!(client_lists_complete(Some(&[2, 1]), Some(&[1, 2])));
        assert!(client_lists_complete(None, Some(&[1, 2])));
    }
}

#[cfg(test)]
mod wm9_tests {
    use super::*;

    fn win(id: u64, desktop: Option<usize>) -> EwmhWindow {
        EwmhWindow {
            id,
            title: "Secret Title".into(),
            app: "SecretApp".into(),
            desktop,
            sticky: false,
            pid: Some(42),
            rect: None,
            minimized: false,
            maximized: false,
            fullscreen: false,
            always_on_top: false,
            urgent: false,
            state_atoms: vec!["ForgedAtom".into()],
            wm_state: None,
        }
    }

    #[test]
    fn wm9_debug_redacts_titles_apps_and_names() {
        let mut s = unsupported_snapshot(":0");
        s.supported = true;
        s.wm_name = Some("SecretWM".into());
        s.desktop_names = vec!["SecretDesk".into()];
        s.windows = vec![win(0x100, Some(0))];
        let out = format!("{s:?} {:?}", s.windows[0]);
        for secret in [
            "Secret Title",
            "SecretApp",
            "SecretWM",
            "SecretDesk",
            "ForgedAtom",
        ] {
            assert!(!out.contains(secret), "Debug leaked {secret}: {out}");
        }
        assert!(out.contains("<redacted>"));
    }

    #[test]
    fn wm9_unsupported_snapshot_serves_nothing() {
        let s = unsupported_snapshot(":99");
        assert!(!s.supported && s.windows.is_empty());
        assert!(s.active_window.is_none() && s.wm_name.is_none());
        assert!(s.desktop_count.is_none() && s.desktop_names.is_empty());
        assert!(s.summary().contains("model only"));
    }

    #[test]
    fn wm9_single_cardinal_and_display_name_exact() {
        assert_eq!(single_cardinal(&[7]), Some(7));
        assert_eq!(single_cardinal(&[]), None);
        // A planted tail must not let the head pass as a
        // well-formed single-cardinal readout.
        assert_eq!(single_cardinal(&[7, 8]), None);
        assert!(valid_display_name(":0"));
        assert!(valid_display_name("unix/:0"));
        assert!(valid_display_name("host.example:10.0"));
        assert!(valid_display_name("[::1]:0"));
        for bad in ["", ":0\nforged", ":0 ", "a\u{202e}b:0", ":0\0x"] {
            assert!(!valid_display_name(bad), "{bad:?} accepted");
        }
        assert!(!valid_display_name(&"x".repeat(256)));
    }

    #[test]
    fn wm9_parser_scans_capped_at_property_size() {
        let cap = MAX_PROP_BYTES / 4;
        let mut values = vec![0u64; cap + 1];
        values[cap] = 5;
        assert_eq!(cardinals_checked(&values), None);
        assert!(cardinals(&values).is_empty());
        assert!(state_flag_set(&values, &[5]).is_empty());
        let mut ids = vec![0u32; cap + 1];
        ids[cap] = 9;
        assert!(parse_client_list(&ids).is_empty());
        assert!(merge_client_lists(None, Some(&ids)).is_empty());
        assert!(!client_lists_truncated(None, Some(&ids)));
    }

    #[test]
    fn wm9_sync_desktop_past_known_count_and_forged_z_order() {
        // Model holds 4 grow-only workspaces, snapshot says
        // 2 desktops: desktop 3 is out of range and must
        // land on the current desktop, not workspace 3.
        let mut wm = crate::model::demo_wm();
        assert_eq!(wm.workspaces.len(), 4);
        wm.z_order = vec![101, 101, 999_999, 101];
        let s = EwmhSnapshot {
            display: ":0".into(),
            supported: true,
            wm_name: None,
            active_window: None,
            current_desktop: Some(1),
            desktop_count: Some(2),
            desktop_names: vec!["one".into(), "two".into()],
            workareas: Vec::new(),
            windows: vec![win(101, Some(3))],
        };
        sync_into(&mut wm, &s);
        assert_eq!(wm.window(101).unwrap().workspace, wm.workspaces[1].id);
        assert_eq!(wm.z_order, vec![101], "forged z duplicates/dead kept");
    }

    #[test]
    fn wm9_sync_refuses_forged_huge_model_and_count() {
        let mut wm = crate::model::demo_wm();
        let base = wm.windows[0].clone();
        for i in 0..crate::shell::MAX_SHELL_SCAN as u64 {
            let mut w = base.clone();
            w.id = 900_000 + i;
            wm.windows.push(w);
        }
        let before = wm.windows.len();
        let s = EwmhSnapshot {
            display: ":0".into(),
            supported: true,
            wm_name: None,
            active_window: None,
            current_desktop: Some(0),
            desktop_count: Some(1),
            desktop_names: vec!["one".into()],
            workareas: Vec::new(),
            windows: vec![win(101, Some(0))],
        };
        sync_into(&mut wm, &s);
        assert_eq!(wm.windows.len(), before, "huge forged model synced");
        // Implausible count is unknown: no grow/rename/switch.
        let mut wm = crate::model::demo_wm();
        let names_before: Vec<String> = wm.workspaces.iter().map(|w| w.name.clone()).collect();
        let mut s2 = s.clone();
        s2.desktop_count = Some(usize::MAX);
        s2.current_desktop = Some(3);
        s2.desktop_names = vec!["x".into(); 4];
        sync_into(&mut wm, &s2);
        let names_after: Vec<String> = wm.workspaces.iter().map(|w| w.name.clone()).collect();
        assert_eq!(names_before, names_after);
        assert!(s2.summary().contains("? desktop(s)"), "{}", s2.summary());
    }

    #[test]
    fn chief1141_sync_refuses_overcap_mru_z_and_quarantines_refused_upsert() {
        let snapshot = |windows: Vec<EwmhWindow>, active: Option<u64>| EwmhSnapshot {
            display: ":0".into(),
            supported: true,
            wm_name: None,
            active_window: active,
            current_desktop: Some(0),
            desktop_count: Some(1),
            desktop_names: vec!["one".into()],
            workareas: Vec::new(),
            windows,
        };
        // MRU or z one past the scan cap: refuse whole,
        // model untouched.
        for over_mru in [true, false] {
            let mut wm = crate::model::demo_wm();
            let before: Vec<u64> = wm.windows.iter().map(|w| w.id).collect();
            if over_mru {
                wm.mru = vec![999_999; crate::shell::MAX_SHELL_SCAN + 1];
            } else {
                wm.z_order = vec![999_999; crate::shell::MAX_SHELL_SCAN + 1];
            }
            let mru_before = wm.mru.clone();
            let z_before = wm.z_order.clone();
            sync_into(&mut wm, &snapshot(vec![win(101, Some(0))], Some(101)));
            assert_eq!(
                wm.windows.iter().map(|w| w.id).collect::<Vec<_>>(),
                before,
                "over_mru={over_mru}"
            );
            assert_eq!(wm.mru, mru_before);
            assert_eq!(wm.z_order, z_before);
            assert!(wm.window(101).is_none());
        }
        // Exactly at the cap sync proceeds and rebuilds.
        let mut wm = crate::model::demo_wm();
        wm.mru = vec![999_999; crate::shell::MAX_SHELL_SCAN];
        sync_into(&mut wm, &snapshot(vec![win(101, Some(0))], Some(101)));
        assert_eq!(wm.mru, vec![101]);
        assert_eq!(wm.z_order, vec![101]);
        assert_eq!(wm.focused, Some(101));

        // Refused upsert (no monitor to place on): the
        // stale twin must not survive as synced/focused.
        let mut wm = crate::model::demo_wm();
        let stale_id = wm.windows[0].id;
        wm.monitors.clear();
        wm.focused = Some(stale_id);
        sync_into(
            &mut wm,
            &snapshot(vec![win(stale_id, Some(0))], Some(stale_id)),
        );
        assert!(wm.window(stale_id).is_none(), "stale twin kept");
        assert!(!wm.mru.contains(&stale_id));
        assert!(!wm.z_order.contains(&stale_id));
        assert_ne!(wm.focused, Some(stale_id));

        // Duplicate existing records: close refuses the
        // ambiguous id, but it still must not enter
        // MRU/z/focus as if it had landed.
        let mut wm = crate::model::demo_wm();
        let dup_id = wm.windows[0].id;
        let twin = wm.windows[0].clone();
        wm.windows.push(twin);
        sync_into(&mut wm, &snapshot(vec![win(dup_id, Some(0))], Some(dup_id)));
        assert!(!wm.mru.contains(&dup_id), "dup in mru {:?}", wm.mru);
        assert!(!wm.z_order.contains(&dup_id));
        assert_ne!(wm.focused, Some(dup_id));
    }
}
