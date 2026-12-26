//! `crabby_shell.dll` — Windows Explorer shell extension.
//!
//! Explorer thumbnail providers and preview handlers are
//! in-proc COM servers, so
//! they cannot live in `crabbyfiles.exe`; this cdylib is the
//! DLL that ships beside the exe (installer + zip; see
//! `packaging/windows/`). It is a thin composition layer:
//!
//! - the COM vtables, class factory, `IStream` reading,
//!   `HBITMAP` creation and registry plan live in
//!   `platform::windows_com` / `platform::shell`;
//! - image decoding lives in `render::image`;
//! - this crate wires the decoder into the thumbnail provider
//!   and the preview handler (`IPreviewHandler` & friends,
//!   painting the decoded image/PDF first page into Explorer's
//!   preview pane) and re-exports the four standard COM DLL
//!   entry points.
//!
//! Registration is per-user (`HKCU`, no admin): either from
//! the app (Settings → System thumbnail toggle, or
//! `crabbyfiles --register-shell`) or directly with
//! `regsvr32 crabby_shell.dll` / `regsvr32 /u crabby_shell.dll`.
//! See `docs/SHELL_INTEGRATION.md`.
//!
//! On non-Windows targets the entry points still compile and
//! export (as inert stubs returning `E_NOTIMPL` / delegating
//! to the platform logic, which itself stubs the registry and
//! `HBITMAP` parts) so `cargo check/test --workspace` passes
//! everywhere; only the Windows build is shipped.

use std::ffi::c_void;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use platform::windows_com::{self, Guid, HResult, ThumbnailPixels};

/// Decode `data` with our own image codecs (PNG/JPEG/GIF/
/// WebP/BMP/PPM, PDF first page) and scale down to fit
/// `cx` x `cx`, preserving aspect ratio, never upscaling.
/// Registered with `platform::windows_com` before Explorer
/// can create a thumbnail provider.
/// Explorer asks for at most a few hundred px; a hostile/huge
/// `cx` must not bless an unbounded thumbnail buffer.
const MAX_THUMBNAIL_CX: u32 = 4096;
const MAX_THUMBNAIL_PIXELS: usize = 16_777_216;
/// Decoded-source ceiling: a small compressed file can expand
/// to a huge raster (render caps at 100M px = 400 MiB of ARGB).
/// Explorer only wants a <=4096px thumbnail, so refuse sources
/// past 64M px instead of cloning/scaling them in-proc.
const MAX_SOURCE_PIXELS: usize = 64_000_000;
/// Animated GIF/WebP: `decode_image` composites *every* frame
/// into a full-canvas clone and only then keeps the first, so
/// the canvas cap alone let a 1x1-frame animation retain
/// 128Mi px (512 MiB) of frames. The composited total
/// (canvas x frames) gets the same budget as a still source.
const MAX_COMPOSITED_PIXELS: u64 = MAX_SOURCE_PIXELS as u64;
/// Inflated-intermediate ceiling (PNG scanlines): a 64M-px
/// RGBA16 PNG inflates to ~512 MiB of raw scanlines held
/// beside the 256 MiB raster. Refuse from IHDR geometry when
/// the implied inflated size passes this bound.
const MAX_INFLATED_BYTES: u64 = 256 * 1024 * 1024;
/// Peak decoder-resident ceiling inside the host process.
/// The per-format caps above bound the *retained* raster, but
/// several decoders hold more than one raster at once (GIF
/// canvas + frame clones + disposal-3 saved canvas, WebP
/// canvas + clones + inner frame + ALPH raster, JPEG
/// coefficient planes + sample planes + raster, VP8L
/// predictor inverse). Charging only the retained size let
/// an at-cap source peak at 576-1088 MiB; every format's
/// sniff now charges its simultaneous buffers against this
/// bound (the PNG raw+raster double-buffer already peaks
/// exactly here).
const MAX_PEAK_BYTES: u64 = 512 * 1024 * 1024;

/// In-flight entry-point/decode calls. `DllCanUnloadNow` only
/// sees platform object/lock counts, which are zero while a
/// `DllGetClassObject`/`DllRegisterServer` call is still
/// executing (and while a decode runs on a fn pointer the host
/// may have stopped refcounting): a concurrent unload check
/// could return `S_OK` and unmap code mid-call. Every entry
/// point and decode holds this guard; unload refuses while
/// any call is in flight.
static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

/// The preview window class registered in platform points
/// into this DLL (wndproc + module handle) for the life of
/// the process and is reused by name, so once a preview
/// factory has been handed out on Windows the DLL must never
/// report unloadable: an unload/reload at a new base would
/// collide with the stale class. Thumbnail-only processes
/// still unload. Off Windows no window class exists, so the
/// pin is not set there.
static PREVIEW_PINNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[must_use = "dropping the guard immediately unpins the DLL"]
struct InFlightGuard;

impl InFlightGuard {
    fn enter() -> Self {
        IN_FLIGHT.fetch_add(1, Ordering::SeqCst);
        Self
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        IN_FLIGHT.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Run `f`, converting a panic into `fallback`. This DLL is
/// loaded in-proc by Explorer: unwinding across an
/// `extern "system"` COM entry point (or back into the
/// platform's `GetThumbnail`) aborts the host process, so a
/// decoder/platform panic on hostile input must surface as an
/// honest failure HRESULT / `None`, never as a crash.
/// Honest limit: the workspace release profile is
/// `panic = "abort"`, where `catch_unwind` cannot catch; this
/// guard covers unwind builds, and the caps/sniffing below are
/// what keep hostile input from reaching a panic in release.
fn guarded<T>(fallback: T, f: impl FnOnce() -> T) -> T {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(fallback)
}

fn source_geometry_ok(width: u32, height: u32, pixels: usize) -> bool {
    width != 0
        && height != 0
        && pixels <= MAX_SOURCE_PIXELS
        && (width as usize)
            .checked_mul(height as usize)
            .is_some_and(|n| n == pixels)
}

/// Explorer extracts thumbnails in parallel, and one decode
/// can hold the 32 MiB stream plus a <=64M-px source raster
/// (~256 MiB) in the host process. Bound in-flight decodes so
/// a folder of hostile images cannot multiply that by the
/// thread count; excess callers wait briefly, then fail
/// honestly (Explorer falls back) instead of queueing forever
/// behind a stuck decode. The waiter queue is capped too:
/// every waiter already holds its <=32 MiB stream buffer (read
/// by the platform before calling us), so an unbounded queue
/// is itself the multiplication this bound exists to stop --
/// callers past the cap fail immediately. New arrivals may
/// not barge ahead of queued waiters.
const MAX_CONCURRENT_DECODES: usize = 2;
const MAX_DECODE_WAITERS: usize = 8;
const DECODE_WAIT: Duration = Duration::from_secs(5);

#[derive(Default)]
struct DecodeSlots {
    active: usize,
    waiting: usize,
    /// Ticket FIFO: counting waiters alone let a new arrival
    /// (or a later waiter woken first) barge into a freed slot
    /// ahead of queued waiters, starving them to timeout.
    /// The first `free_slots` tickets may take a slot (strict
    /// head-only admission wasted the second slot whenever
    /// the head thread was descheduled).
    next_ticket: u64,
    head_ticket: u64,
    /// Tickets that finished (acquired out of head order or
    /// timed out) before the head reached them; skipped when
    /// the head advances past them.
    finished: Vec<u64>,
}

impl DecodeSlots {
    fn advance_head(&mut self) {
        self.head_ticket = self.head_ticket.wrapping_add(1);
        while let Some(i) = self.finished.iter().position(|t| *t == self.head_ticket) {
            self.finished.swap_remove(i);
            self.head_ticket = self.head_ticket.wrapping_add(1);
        }
    }

    /// Record `ticket` as finished. Callers reserve capacity
    /// before queueing (see `acquire_from`), so this push
    /// never reallocates: a panic mid-push would otherwise
    /// lose the ticket and strand every later waiter behind
    /// a phantom head.
    fn finish(&mut self, ticket: u64) {
        if ticket == self.head_ticket {
            self.advance_head();
        } else {
            self.finished.push(ticket);
        }
    }
}

struct DecodeGate {
    slots: Mutex<DecodeSlots>,
    cvar: Condvar,
}

static DECODE_GATE: DecodeGate = DecodeGate {
    slots: Mutex::new(DecodeSlots {
        active: 0,
        waiting: 0,
        next_ticket: 0,
        head_ticket: 0,
        finished: Vec::new(),
    }),
    cvar: Condvar::new(),
};

#[must_use = "dropping the permit immediately frees the decode slot"]
struct DecodePermit {
    gate: &'static DecodeGate,
}

impl DecodePermit {
    fn acquire() -> Option<Self> {
        Self::acquire_from(&DECODE_GATE, DECODE_WAIT)
    }

    #[cfg(test)]
    fn acquire_wait(wait: Duration) -> Option<Self> {
        Self::acquire_from(&DECODE_GATE, wait)
    }

    fn acquire_from(gate: &'static DecodeGate, wait: Duration) -> Option<Self> {
        let deadline = Instant::now().checked_add(wait)?;
        let mut slots = gate.slots.lock().unwrap_or_else(|e| e.into_inner());
        if slots.active < MAX_CONCURRENT_DECODES && slots.waiting == 0 {
            slots.active += 1;
            return Some(Self { gate });
        }
        if slots.waiting >= MAX_DECODE_WAITERS {
            return None;
        }
        // Reserve finished-set capacity for every queued
        // waiter plus this one *before* mutating ticket
        // state, so `finish` pushes never reallocate (and a
        // reserve panic leaves the gate consistent).
        let reserve = slots.waiting + 1;
        slots.finished.reserve(reserve);
        let ticket = slots.next_ticket;
        slots.next_ticket = slots.next_ticket.wrapping_add(1);
        slots.waiting += 1;
        loop {
            // Slot check before the deadline check: a slot freed
            // at the deadline instant is taken, not refused.
            // The first `free_slots` tickets are eligible (no
            // barging past them, no idle second slot).
            let free_slots = MAX_CONCURRENT_DECODES.saturating_sub(slots.active);
            // Live tickets ahead of this one: ticket distance
            // minus finished tickets in between (a timed-out
            // ticket must not keep reserving a slot).
            let distance = ticket.wrapping_sub(slots.head_ticket);
            let finished_ahead = slots
                .finished
                .iter()
                .filter(|t| t.wrapping_sub(slots.head_ticket) < distance)
                .count() as u64;
            if free_slots > 0 && distance - finished_ahead < free_slots as u64 {
                slots.active += 1;
                slots.waiting -= 1;
                slots.finish(ticket);
                // Wake the new head if a slot remains; notify_all
                // because notify_one could wake a non-head waiter
                // and strand the head asleep.
                gate.cvar.notify_all();
                return Some(Self { gate });
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                slots.waiting -= 1;
                let was_head = ticket == slots.head_ticket;
                slots.finish(ticket);
                if was_head {
                    gate.cvar.notify_all();
                }
                return None;
            };
            let (guard, _timeout) = gate
                .cvar
                .wait_timeout(slots, remaining)
                .unwrap_or_else(|e| e.into_inner());
            slots = guard;
        }
    }
}

impl Drop for DecodePermit {
    fn drop(&mut self) {
        let mut slots = self.gate.slots.lock().unwrap_or_else(|e| e.into_inner());
        slots.active = slots.active.saturating_sub(1);
        // The head waiter must wake; notify_one might pick a
        // non-head waiter, which would re-wait and lose it.
        self.gate.cvar.notify_all();
    }
}

fn be_u32(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(data.get(at..at + 4)?.try_into().ok()?))
}
fn le_u32(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}
fn le_u16(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from(u16::from_le_bytes(
        data.get(at..at + 2)?.try_into().ok()?,
    )))
}
fn le_24(data: &[u8], at: usize) -> Option<u32> {
    let b = data.get(at..at + 3)?;
    Some(u32::from(b[0]) | u32::from(b[1]) << 8 | u32::from(b[2]) << 16)
}

/// Source dimensions read from the container header, in the
/// same dispatch order as `render::image::decode_image`, or
/// `None` when the header does not certainly declare them
/// (PDF/SVG render bounded elsewhere; anything ambiguous is
/// left for the decoder to judge). The post-decode cap alone
/// let a crafted header expand to the render crate's 100M-px
/// ceiling (~400 MiB) inside Explorer before being refused;
/// sniffing refuses over-cap sources before any raster exists.
/// Only certain declarations are returned, so a sniffed size
/// can never refuse an image the decoder would have shrunk.
fn sniff_source_dimensions(data: &[u8]) -> Option<(u64, u64)> {
    let dims = |w: u32, h: u32| Some((u64::from(w), u64::from(h)));
    if data.starts_with(&[0xFF, 0xD8]) {
        // JPEG: walk length-prefixed segments to the first SOF
        // the decoder accepts (C0/C1/C2); entropy data (after
        // SOS) is never scanned, so marker-like bytes inside a
        // scan cannot spoof dimensions.
        let mut pos = 2usize;
        loop {
            if data.get(pos) != Some(&0xFF) {
                return None;
            }
            let mut i = pos + 1;
            while data.get(i) == Some(&0xFF) {
                i += 1; // fill bytes
            }
            let marker = *data.get(i)?;
            pos = i + 1;
            match marker {
                0x00 | 0x01 | 0xD0..=0xD9 => return None,
                0xC0..=0xC2 => {
                    // length(2) precision(1) height(2) width(2)
                    let h = u32::from(u16::from_be_bytes(
                        data.get(pos + 3..pos + 5)?.try_into().ok()?,
                    ));
                    let w = u32::from(u16::from_be_bytes(
                        data.get(pos + 5..pos + 7)?.try_into().ok()?,
                    ));
                    return dims(w, h);
                }
                0xDA => return None, // SOS before SOF: decoder refuses
                _ => {
                    let len =
                        usize::from(u16::from_be_bytes(data.get(pos..pos + 2)?.try_into().ok()?));
                    if len < 2 {
                        return None;
                    }
                    pos = pos.checked_add(len)?;
                }
            }
        }
    }
    if data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
        // PNG: first chunk must be a 13-byte IHDR.
        if be_u32(data, 8)? != 13 || data.get(12..16)? != b"IHDR" {
            return None;
        }
        return dims(be_u32(data, 16)?, be_u32(data, 20)?);
    }
    if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        // Logical screen descriptor is the composited canvas.
        return dims(le_u16(data, 6)?, le_u16(data, 8)?);
    }
    if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        let chunk = data.get(12..16)?;
        return match chunk {
            // VP8X canvas: 24-bit (size-1) fields after flags.
            b"VP8X" => dims(le_24(data, 24)? + 1, le_24(data, 27)? + 1),
            // VP8L: 0x2f signature, then 14-bit (size-1) fields.
            b"VP8L" if data.get(20) == Some(&0x2f) => {
                let bits = le_u32(data, 21)?;
                dims((bits & 0x3fff) + 1, ((bits >> 14) & 0x3fff) + 1)
            }
            // VP8 lossy: frame tag(3), magic 9d 01 2a, then
            // 14-bit dimensions with 2 scale bits above each.
            b"VP8 " if data.get(23..26) == Some(&[0x9d, 0x01, 0x2a]) => {
                dims(le_u16(data, 26)? & 0x3fff, le_u16(data, 28)? & 0x3fff)
            }
            _ => None,
        };
    }
    if data.starts_with(b"BM") {
        // Only the DIB header sizes the decoder accepts.
        let header = le_u32(data, 14)?;
        if !matches!(header, 40 | 52 | 56 | 108 | 124) {
            return None;
        }
        let w = i32::from_le_bytes(data.get(18..22)?.try_into().ok()?);
        let h = i32::from_le_bytes(data.get(22..26)?.try_into().ok()?);
        if w <= 0 || h == 0 {
            return None;
        }
        return dims(w as u32, h.unsigned_abs());
    }
    if data.len() >= 3
        && data[0] == b'P'
        && matches!(data[1], b'2' | b'3' | b'5' | b'6')
        && data[2].is_ascii_whitespace()
    {
        // PPM/PGM header tokens, `#` comments skipped as the
        // decoder skips them; bounded scan, digits only.
        let mut pos = 2usize;
        let mut found = [0u64; 2];
        for slot in &mut found {
            loop {
                match data.get(pos) {
                    Some(b) if b.is_ascii_whitespace() => pos += 1,
                    Some(b'#') => {
                        while data.get(pos).is_some_and(|b| *b != b'\n') {
                            pos += 1;
                        }
                    }
                    _ => break,
                }
            }
            let start = pos;
            let mut value: u64 = 0;
            while let Some(b) = data.get(pos).filter(|b| b.is_ascii_digit()) {
                value = value.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
                if value > u64::from(u32::MAX) {
                    return None;
                }
                pos += 1;
            }
            if pos == start || pos - start > 10 {
                return None;
            }
            *slot = value;
        }
        return Some((found[0], found[1]));
    }
    None
}

/// JPEG peak-memory and scan-work budget. The SOF dimensions
/// alone undercharge the decoder, which simultaneously holds
/// per-component coefficient blocks (256 bytes each), sample
/// planes, and the output raster; and a progressive file can
/// carry thousands of scans, each visiting every block, in a
/// few tens of KiB. Walk the segment structure (entropy data
/// is skipped stuffed-byte/RST aware, never marker-scanned)
/// charging both. Malformed framing defers to the decoder,
/// which refuses it; budgets already exceeded by counted
/// scans/blocks refuse immediately.
const MAX_JPEG_SCAN_BLOCKS: u64 = 32_000_000;
/// Segment-count ceiling: millions of tiny APP/COM/DHT
/// segments are linear allocation churn in the decoder
/// before any scan work is charged. Legitimate files carry
/// at most a few dozen segments plus their scans.
const MAX_JPEG_SEGMENTS: u64 = 10_000;

fn jpeg_over_budget(data: &[u8]) -> bool {
    let mut pos = 2usize;
    let mut total_blocks: u64 = 0;
    // Per-component block counts by component id, so a
    // single-component progressive scan is charged only the
    // blocks it actually visits (charging every component
    // for every scan refused legitimate multi-component
    // progressive files at a quarter of the real work).
    let mut component_blocks: [(u8, u64); 4] = [(0, 0); 4];
    let mut scan_work: u64 = 0;
    let mut segments: u64 = 0;
    loop {
        segments += 1;
        if segments > MAX_JPEG_SEGMENTS {
            return true;
        }
        if data.get(pos) != Some(&0xFF) {
            return false;
        }
        let mut i = pos + 1;
        while data.get(i) == Some(&0xFF) {
            i += 1;
        }
        let Some(&marker) = data.get(i) else {
            return false;
        };
        pos = i + 1;
        match marker {
            0x00 | 0x01 | 0xD0..=0xD9 => return false,
            0xC0..=0xC2 => {
                // length(2) precision(1) height(2) width(2)
                // ncomp(1) then 3 bytes per component.
                let Some(len) = data
                    .get(pos..pos + 2)
                    .and_then(|b| b.try_into().ok())
                    .map(|b: [u8; 2]| usize::from(u16::from_be_bytes(b)))
                else {
                    return false;
                };
                let (Some(h), Some(w), Some(&ncomp)) = (
                    data.get(pos + 3..pos + 5)
                        .and_then(|b| b.try_into().ok())
                        .map(|b: [u8; 2]| u64::from(u16::from_be_bytes(b))),
                    data.get(pos + 5..pos + 7)
                        .and_then(|b| b.try_into().ok())
                        .map(|b: [u8; 2]| u64::from(u16::from_be_bytes(b))),
                    data.get(pos + 7),
                ) else {
                    return false;
                };
                if len < 8 + 3 * usize::from(ncomp) || !(1..=4).contains(&ncomp) {
                    return false;
                }
                let mut sampling = [(0u64, 0u64); 4];
                let (mut hmax, mut vmax) = (1u64, 1u64);
                for c in 0..usize::from(ncomp) {
                    let Some(&hv) = data.get(pos + 9 + 3 * c) else {
                        return false;
                    };
                    let (ch, cv) = (u64::from(hv >> 4), u64::from(hv & 0x0F));
                    if !(1..=4).contains(&ch) || !(1..=4).contains(&cv) {
                        return false;
                    }
                    sampling[c] = (ch, cv);
                    hmax = hmax.max(ch);
                    vmax = vmax.max(cv);
                }
                let mut planes: u64 = 0;
                for (c, &(ch, cv)) in sampling[..usize::from(ncomp)].iter().enumerate() {
                    let cw = (w * ch).div_ceil(hmax);
                    let chh = (h * cv).div_ceil(vmax);
                    planes += cw * chh;
                    let blocks = cw.div_ceil(8) * chh.div_ceil(8);
                    total_blocks += blocks;
                    // Component id byte precedes the sampling
                    // byte in each 3-byte component spec.
                    if let Some(&id) = data.get(pos + 8 + 3 * c) {
                        component_blocks[c] = (id, blocks);
                    }
                }
                // Coefficients + sample planes + ARGB raster,
                // all live together in the decoder's render.
                let peak = total_blocks
                    .checked_mul(256)
                    .and_then(|n| n.checked_add(planes))
                    .and_then(|n| n.checked_add(w * h * 4));
                if peak.is_none_or(|n| n > MAX_PEAK_BYTES) {
                    return true;
                }
                pos += len;
            }
            0xDA => {
                // SOS: length-prefixed header, then entropy
                // data until the next real marker.
                let Some(len) = data
                    .get(pos..pos + 2)
                    .and_then(|b| b.try_into().ok())
                    .map(|b: [u8; 2]| usize::from(u16::from_be_bytes(b)))
                else {
                    return false;
                };
                if len < 2 {
                    return false;
                }
                // SOS header: ns(1), per component id(1) +
                // table selectors(1), then Ss/Se/AhAl. Charge
                // the scanned components' blocks; unknown or
                // malformed headers charge every block
                // (conservative, decoder judges validity).
                // AC refinement scans (Ah > 0) walk all 63
                // coefficients per block in the decoder's
                // EOB-run path, so they charge 4x.
                let mut charge = total_blocks;
                if let Some(&ns) = data.get(pos + 2) {
                    if (1..=4).contains(&ns) && len >= 6 + 2 * usize::from(ns) {
                        let mut sum: u64 = 0;
                        let mut known = true;
                        for c in 0..usize::from(ns) {
                            match data.get(pos + 3 + 2 * c) {
                                Some(&id) => {
                                    match component_blocks
                                        .iter()
                                        .find(|(cid, blocks)| *cid == id && *blocks > 0)
                                    {
                                        Some((_, blocks)) => sum += blocks,
                                        None => known = false,
                                    }
                                }
                                None => known = false,
                            }
                        }
                        if known {
                            charge = sum;
                        }
                        if let Some(&ahal) = data.get(pos + 3 + 2 * usize::from(ns) + 2) {
                            if ahal >> 4 > 0 {
                                charge = charge.saturating_mul(4);
                            }
                        }
                    }
                }
                scan_work = scan_work.saturating_add(charge);
                if scan_work > MAX_JPEG_SCAN_BLOCKS {
                    return true;
                }
                pos += len;
                // Skip entropy: FF00 is a stuffed data byte,
                // FFD0-D7 restart markers, FFFF fill; any
                // other FFxx ends the scan.
                loop {
                    match data.get(pos) {
                        None => return false,
                        Some(0xFF) => match data.get(pos + 1) {
                            Some(0x00) | Some(0xD0..=0xD7) => pos += 2,
                            Some(0xFF) => pos += 1,
                            Some(_) => break,
                            None => return false,
                        },
                        Some(_) => pos += 1,
                    }
                }
            }
            _ => {
                let Some(len) = data
                    .get(pos..pos + 2)
                    .and_then(|b| b.try_into().ok())
                    .map(|b: [u8; 2]| usize::from(u16::from_be_bytes(b)))
                else {
                    return false;
                };
                if len < 2 {
                    return false;
                }
                pos += len;
            }
        }
    }
}

/// Skip a GIF sub-block chain starting at `pos`; `None` when
/// truncated (the decoder refuses those too).
fn gif_skip_sub_blocks(data: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = usize::from(*data.get(pos)?);
        pos += 1;
        if len == 0 {
            return Some(pos);
        }
        pos = pos.checked_add(len)?;
        if pos > data.len() {
            return None;
        }
    }
}

/// LZW work budget for one GIF frame, simulated over the
/// sub-block payload bytes as they are walked. The decoder
/// rebuilds its dictionary (one heap `Vec` per literal) on
/// every clear code and accepts clears without limit before
/// the output completes: a 1x1 frame can carry ~89M clears
/// in the stream cap. Legitimate encoders clear at start
/// and when the 4096-entry dictionary fills -- at most one
/// clear per ~3840 output pixels -- so clears are budgeted
/// against the frame rect, and total codes against rect +
/// clears (every non-clear code emits at least one pixel).
/// Malformed code streams defer to the decoder; budgets
/// already exceeded by counted codes refuse immediately.
struct GifLzwBudget {
    clear: u32,
    eoi: u32,
    code_size: u32,
    table_len: u32,
    prev: bool,
    first: bool,
    done: bool,
    clears: u64,
    codes: u64,
    rect_pixels: u64,
    bit_buf: u32,
    bit_len: u32,
}

impl GifLzwBudget {
    fn new(min_code_size: u8, rect_pixels: u64) -> Option<Self> {
        if !(2..=8).contains(&min_code_size) || rect_pixels == 0 {
            return None;
        }
        let clear = 1u32 << min_code_size;
        Some(Self {
            clear,
            eoi: clear + 1,
            code_size: u32::from(min_code_size) + 1,
            table_len: clear + 2,
            prev: false,
            first: true,
            done: false,
            clears: 0,
            codes: 0,
            rect_pixels,
            bit_buf: 0,
            bit_len: 0,
        })
    }

    /// Feed one payload byte; true when a budget is exceeded.
    fn feed(&mut self, byte: u8) -> bool {
        if self.done {
            return false;
        }
        self.bit_buf |= u32::from(byte) << self.bit_len;
        self.bit_len += 8;
        while self.bit_len >= self.code_size {
            let code = self.bit_buf & ((1u32 << self.code_size) - 1);
            self.bit_buf >>= self.code_size;
            self.bit_len -= self.code_size;
            if self.first && code != self.clear {
                self.done = true; // decoder refuses; defer
                return false;
            }
            self.first = false;
            if code == self.eoi {
                self.done = true;
                return false;
            }
            self.codes += 1;
            if code == self.clear {
                self.clears += 1;
                if self.clears > 4 + self.rect_pixels / 2048 {
                    return true;
                }
                self.table_len = self.clear + 2;
                self.code_size = self.clear.trailing_zeros() + 1;
                self.prev = false;
            } else if code <= self.table_len {
                if self.prev && self.table_len < 4096 {
                    self.table_len += 1;
                    if self.table_len == (1u32 << self.code_size) && self.code_size < 12 {
                        self.code_size += 1;
                    }
                }
                self.prev = true;
            } else {
                self.done = true; // decoder refuses; defer
                return false;
            }
            if self.codes > self.rect_pixels + self.clears + 2 {
                return true;
            }
        }
        false
    }
}

/// Animated GIF composited-pixel and peak-memory budgets,
/// counted by walking the block structure exactly as the
/// decoder does. Refuses as soon as the frames counted so
/// far break either budget, so a malformed tail cannot hide
/// frames already counted; a malformed prefix defers to the
/// decoder, which refuses it before retaining more than the
/// frames counted here. Peak charges every simultaneous
/// raster: the working canvas, one retained clone per frame,
/// the disposal-3 saved canvas, and the largest frame's LZW
/// index plane -- an at-cap 64M-px canvas with disposal 3
/// otherwise peaks at three full rasters (768 MiB).
fn gif_animation_over_budget(data: &[u8], canvas_pixels: u64) -> bool {
    if canvas_pixels == 0 {
        return false;
    }
    let max_frames = MAX_COMPOSITED_PIXELS / canvas_pixels;
    let Some(&packed) = data.get(10) else {
        return false;
    };
    let mut pos = 13usize;
    if packed & 0x80 != 0 {
        pos += 3usize << ((packed & 0x07) + 1);
    }
    let mut frames: u64 = 0;
    let mut disposal3 = false;
    let mut max_rect_pixels: u64 = 0;
    let mut max_payload_bytes: u64 = 0;
    let mut blocks: u64 = 0;
    // Peak with the frames counted so far; disposal-3 seen in
    // a graphic-control extension charges the saved canvas
    // from that frame on. The decoder's compressed-payload
    // copy stays live through decode/composite/clone, so the
    // largest frame payload is charged too.
    let peak_over = |frames: u64, disposal3: bool, max_rect_pixels: u64, payload: u64| {
        canvas_pixels
            .checked_mul(frames + 1 + u64::from(disposal3))
            .and_then(|px| px.checked_mul(4))
            .and_then(|bytes| bytes.checked_add(max_rect_pixels))
            .and_then(|bytes| bytes.checked_add(payload))
            .is_none_or(|bytes| bytes > MAX_PEAK_BYTES)
    };
    loop {
        blocks += 1;
        if blocks > 200_000 {
            // Millions of tiny extensions are allocation churn
            // in the decoder; legitimate files carry a handful
            // of blocks per frame and frames are capped.
            return true;
        }
        match data.get(pos) {
            Some(0x3B) | None => {
                return peak_over(frames, disposal3, max_rect_pixels, max_payload_bytes)
            }
            Some(0x21) => {
                // Graphic control extension: label 0xF9, one
                // 4-byte block whose packed byte carries the
                // disposal method in bits 2-4. Only the exact
                // shape the decoder accepts charges the clone;
                // anything else is refused by the decoder.
                if data.get(pos + 1) == Some(&0xF9)
                    && data.get(pos + 2) == Some(&4)
                    && data.get(pos + 3).is_some_and(|p| (p >> 2) & 0x07 == 3)
                {
                    disposal3 = true;
                    if peak_over(frames + 1, disposal3, max_rect_pixels, max_payload_bytes) {
                        return true;
                    }
                }
                // Extension: label byte, then sub-blocks.
                let Some(next) = gif_skip_sub_blocks(data, pos + 2) else {
                    return false;
                };
                pos = next;
            }
            Some(0x2C) => {
                frames += 1;
                if frames > max_frames {
                    return true;
                }
                // Frame rect (left/top/width/height after the
                // introducer) sizes the LZW index plane.
                let mut rect_pixels: u64 = 0;
                if let (Some(fw), Some(fh)) = (le_u16(data, pos + 5), le_u16(data, pos + 7)) {
                    rect_pixels = u64::from(fw) * u64::from(fh);
                    max_rect_pixels = max_rect_pixels.max(rect_pixels);
                }
                if peak_over(frames, disposal3, max_rect_pixels, max_payload_bytes) {
                    return true;
                }
                // Descriptor (9 bytes after introducer), optional
                // local table, LZW minimum code size, sub-blocks.
                let Some(&ipacked) = data.get(pos + 9) else {
                    return false;
                };
                let mut next = pos + 10;
                if ipacked & 0x80 != 0 {
                    next += 3usize << ((ipacked & 0x07) + 1);
                }
                let Some(&min_code_size) = data.get(next) else {
                    return false;
                };
                // Walk the sub-blocks feeding the LZW work
                // budget and counting payload bytes.
                let mut budget = GifLzwBudget::new(min_code_size, rect_pixels);
                let mut payload_bytes: u64 = 0;
                let mut p = next + 1;
                loop {
                    let Some(&len) = data.get(p) else {
                        return false;
                    };
                    p += 1;
                    if len == 0 {
                        break;
                    }
                    let Some(chunk) = data.get(p..p + usize::from(len)) else {
                        return false;
                    };
                    payload_bytes += u64::from(len);
                    if let Some(b) = budget.as_mut() {
                        for &byte in chunk {
                            if b.feed(byte) {
                                return true;
                            }
                        }
                    }
                    p += usize::from(len);
                }
                max_payload_bytes = max_payload_bytes.max(payload_bytes);
                if peak_over(frames, disposal3, max_rect_pixels, max_payload_bytes) {
                    return true;
                }
                pos = p;
            }
            Some(_) => return false,
        }
    }
}

/// Dimensions declared by a VP8/VP8L chunk payload, or `None`
/// when the payload header does not certainly declare them.
fn webp_inner_dimensions(kind: &[u8], payload: &[u8]) -> Option<(u64, u64)> {
    match kind {
        b"VP8L" if payload.first() == Some(&0x2f) => {
            let bits = le_u32(payload, 1)?;
            Some((
                u64::from((bits & 0x3fff) + 1),
                u64::from(((bits >> 14) & 0x3fff) + 1),
            ))
        }
        b"VP8 " if payload.get(3..6) == Some(&[0x9d, 0x01, 0x2a]) => Some((
            u64::from(le_u16(payload, 6)? & 0x3fff),
            u64::from(le_u16(payload, 8)? & 0x3fff),
        )),
        _ => None,
    }
}

/// VP8L transform-prefix budget. The decoder's transform
/// loop has no count or duplicate limit, and every inverse
/// transform walks the full raster: subtract-green repeats
/// cost 3 bits each, so ~89M of them fit the stream cap
/// (multi-GB retained transform list, O(pixels) work each).
/// The spec allows each transform type at most once, so a
/// second subtract-green in the parseable prefix refuses.
/// Predictor/cross-color transforms carry entropy-coded
/// subimages the sniff cannot skip; their retained subimage
/// (tile >= 4, so at most ceil(w/4)*ceil(h/4) px) plus a
/// possible meta-prefix subimage behind it are charged to
/// peak instead. When the prefix parses to completion, the
/// cache/meta header bits are parsed exactly and only a
/// present meta subimage is charged. Truncated prefixes
/// defer to the decoder with no charge.
struct Vp8lPrefix {
    subtract_repeat: bool,
    /// Subimage allowances to charge, in units of a tile-4
    /// subimage (ceil(w/4)*ceil(h/4) px): predictor/cross
    /// charge 2 (their subimage + possible meta behind it),
    /// color-index charges 1 (possible meta), a parsed meta
    /// header charges its exact tile instead.
    charge_units: u64,
    meta_tile: Option<u64>,
}

fn vp8l_prefix(stream: &[u8], headerless: bool) -> Vp8lPrefix {
    let none = Vp8lPrefix {
        subtract_repeat: false,
        charge_units: 0,
        meta_tile: None,
    };
    let mut bit_pos = if headerless { 0 } else { 40 };
    let mut read = |n: u32| -> Option<u32> {
        let mut value = 0u32;
        for i in 0..n {
            let byte = *stream.get((bit_pos + i as usize) / 8)?;
            let bit = (byte >> ((bit_pos + i as usize) % 8)) & 1;
            value |= u32::from(bit) << i;
        }
        bit_pos += n as usize;
        Some(value)
    };
    let mut subtract_green = 0u32;
    loop {
        match read(1) {
            None => return none,
            Some(0) => break,
            Some(_) => match read(2) {
                Some(2) => {
                    subtract_green += 1;
                    if subtract_green > 1 {
                        return Vp8lPrefix {
                            subtract_repeat: true,
                            ..none
                        };
                    }
                }
                Some(0) | Some(1) => {
                    return Vp8lPrefix {
                        charge_units: 2,
                        ..none
                    };
                }
                Some(_) => {
                    return Vp8lPrefix {
                        charge_units: 1,
                        ..none
                    };
                }
                None => return none,
            },
        }
    }
    // Cache-bits header, then meta-prefix presence.
    match read(1) {
        Some(1) => {
            if read(4).is_none() {
                return none;
            }
        }
        Some(_) => {}
        None => return none,
    }
    match read(1) {
        Some(1) => match read(3) {
            Some(bits) => Vp8lPrefix {
                meta_tile: Some(1u64 << (bits + 2)),
                ..none
            },
            None => none,
        },
        _ => none,
    }
}

fn dims_over_cap(w: u64, h: u64) -> bool {
    w == 0
        || h == 0
        || w.checked_mul(h)
            .is_none_or(|n| n > MAX_SOURCE_PIXELS as u64)
}

/// Walk RIFF chunks in `data[start..end]`, calling `f` per
/// chunk; stops (deferring to the decoder, which refuses
/// malformed chunk framing) on truncation/bad padding, and
/// stops early when `f` returns true.
fn webp_walk_chunks(
    data: &[u8],
    start: usize,
    end: usize,
    chunk_count: &std::cell::Cell<u64>,
    f: &mut impl FnMut(&[u8], &[u8]) -> bool,
) -> bool {
    let mut pos = start;
    while pos < end {
        chunk_count.set(chunk_count.get() + 1);
        if chunk_count.get() > 100_000 {
            // The decoder collects a Vec entry per chunk
            // before decoding; millions of empty chunks are
            // ~128 MiB of transient allocation. Legitimate
            // files carry at most ~2 chunks per animation
            // frame and frames are capped at 10,000.
            return true;
        }
        let Some(kind) = data.get(pos..pos + 4) else {
            return false;
        };
        let Some(size) = le_u32(data, pos + 4).map(|n| n as usize) else {
            return false;
        };
        let payload_start = pos + 8;
        let Some(payload_end) = payload_start.checked_add(size) else {
            return false;
        };
        if payload_end > end {
            return false;
        }
        if size & 1 == 1 && data.get(payload_end) != Some(&0) {
            return false;
        }
        if f(kind, &data[payload_start..payload_end]) {
            return true;
        }
        pos = payload_end + (size & 1);
    }
    false
}

/// ALPH chunk facts kept from the walk: header byte plus
/// the VP8L prefix charge for a compressed alpha stream.
type AlphInfo = (u8, u64, Option<u64>);

fn alph_info(payload: &[u8]) -> Option<AlphInfo> {
    let header = *payload.first()?;
    if header & 0x03 == 1 {
        let prefix = vp8l_prefix(&payload[1..], true);
        if prefix.subtract_repeat {
            // Signal over-budget through an impossible charge.
            return Some((header, u64::MAX, None));
        }
        Some((header, prefix.charge_units, prefix.meta_tile))
    } else {
        Some((header, 0, None))
    }
}

/// Peak bytes for one decoded WebP image chunk plus its
/// optional ALPH chunk, and the decoded raster bytes (alive
/// while an animated frame is composited and cloned), or
/// `None` when the inner dimensions are not certainly
/// declared (defer to the decoder). VP8L charges two
/// rasters: the predictor inverse transform allocates a
/// second full raster beside the first, plus transform/meta
/// subimage allowances from the prefix parse. A compressed
/// ALPH charges its VP8L raster (again possibly doubled by
/// the predictor) beside the still/frame image; raw ALPH
/// charges only its byte plane. `alph_pixels` is the
/// image/frame-rect area the alpha plane covers.
fn webp_image_peak_bytes(
    kind: &[u8],
    payload: &[u8],
    alph: Option<AlphInfo>,
    alph_pixels: Option<u64>,
) -> Option<(u64, u64)> {
    let (w, h) = webp_inner_dimensions(kind, payload)?;
    let pixels = w.checked_mul(h)?;
    let raster = pixels.checked_mul(4)?;
    let rasters: u64 = if kind == b"VP8L" { 2 } else { 1 };
    let mut peak = pixels.checked_mul(4 * rasters)?;
    if kind == b"VP8L" {
        let prefix = vp8l_prefix(payload, false);
        if prefix.subtract_repeat {
            return Some((u64::MAX, raster));
        }
        let subimage = |tile: u64| {
            w.div_ceil(tile)
                .checked_mul(h.div_ceil(tile))
                .and_then(|px| px.checked_mul(4))
        };
        let extra = match prefix.meta_tile {
            Some(tile) => subimage(tile)?,
            None => subimage(4)?.checked_mul(prefix.charge_units)?,
        };
        peak = peak.checked_add(extra)?;
    }
    if let Some((header, charge_units, meta_tile)) = alph {
        let area = alph_pixels.unwrap_or(pixels);
        peak = peak.checked_add(match header & 0x03 {
            // Compressed: VP8L raster + predictor twin +
            // subimage allowances (area/4 bytes per unit).
            1 => {
                let extra = match meta_tile {
                    Some(tile) => area.checked_mul(4)? / (tile * tile),
                    None => (area / 4).checked_mul(charge_units)?,
                };
                area.checked_mul(8)?.checked_add(extra)?
            }
            // Raw plane.
            0 => area,
            // Unsupported method: decoder refuses before the
            // plane exists; charge nothing extra.
            _ => 0,
        })?;
    }
    Some((peak, raster))
}

/// WebP container-vs-inner budget: the VP8X canvas is not the
/// decoded size -- the decoder fully decodes the inner
/// VP8/VP8L chunk (up to its 100M-px cap) and only then
/// checks it against the canvas/frame rect. Sniff every
/// inner image chunk (still and per-ANMF-frame) against the
/// source cap, animated files against the composited budget
/// (canvas x ANMF frames), and every shape against the peak
/// ceiling (canvas + retained clones + inner frame + ALPH).
fn webp_over_budget(data: &[u8], canvas: Option<(u64, u64)>) -> bool {
    let mut frames: u64 = 0;
    let mut max_frame_peak: u64 = 0;
    let mut max_frame_raster: u64 = 0;
    let mut still_alph: Option<AlphInfo> = None;
    let mut still_peak: u64 = 0;
    let chunk_count = std::cell::Cell::new(0u64);
    let over = webp_walk_chunks(data, 12, data.len(), &chunk_count, &mut |kind, payload| {
        match kind {
            b"ALPH" => {
                // Still-image alpha; only its header byte is
                // charged, but the chunk may precede or follow
                // the image chunk, so keep the header.
                still_alph = alph_info(payload);
                false
            }
            b"VP8 " | b"VP8L" => {
                if webp_inner_dimensions(kind, payload).is_some_and(|(w, h)| dims_over_cap(w, h)) {
                    return true;
                }
                if let Some((peak, _)) = webp_image_peak_bytes(kind, payload, still_alph, None) {
                    still_peak = still_peak.max(peak);
                    if still_peak > MAX_PEAK_BYTES {
                        return true;
                    }
                }
                false
            }
            b"ANMF" => {
                frames += 1;
                if let Some((w, h)) = canvas {
                    if w.checked_mul(h)
                        .and_then(|n| n.checked_mul(frames))
                        .is_none_or(|n| n > MAX_COMPOSITED_PIXELS)
                    {
                        return true;
                    }
                }
                // Frame header is 16 bytes (x/2, y/2, w-1, h-1
                // as 24-bit fields), then sub-chunks (optional
                // ALPH, then VP8/VP8L).
                if payload.len() < 16 {
                    return false;
                }
                let rect_pixels = (u64::from(le_24(payload, 6).unwrap_or(0)) + 1)
                    * (u64::from(le_24(payload, 9).unwrap_or(0)) + 1);
                let mut frame_alph: Option<AlphInfo> = None;
                let mut frame_peak: u64 = 0;
                let mut frame_raster: u64 = 0;
                let inner_over = webp_walk_chunks(
                    payload,
                    16,
                    payload.len(),
                    &chunk_count,
                    &mut |k, p| match k {
                        b"ALPH" => {
                            frame_alph = alph_info(p);
                            false
                        }
                        b"VP8 " | b"VP8L" => {
                            if webp_inner_dimensions(k, p).is_some_and(|(w, h)| dims_over_cap(w, h))
                            {
                                return true;
                            }
                            if let Some((peak, raster)) =
                                webp_image_peak_bytes(k, p, frame_alph, Some(rect_pixels))
                            {
                                frame_peak = frame_peak.max(peak);
                                frame_raster = frame_raster.max(raster);
                            }
                            false
                        }
                        _ => false,
                    },
                );
                if inner_over {
                    return true;
                }
                max_frame_peak = max_frame_peak.max(frame_peak);
                max_frame_raster = max_frame_raster.max(frame_raster);
                // Peak is the larger of decoding the last frame
                // (retained clones + canvas + inner image) and
                // compositing/cloning it (clones + canvas + the
                // still-live frame raster + the new clone):
                // a single full-canvas VP8 frame peaks at
                // three canvas rasters, not two.
                if let Some((w, h)) = canvas {
                    let canvas_bytes = w.checked_mul(h).and_then(|n| n.checked_mul(4));
                    let peak = canvas_bytes.and_then(|cb| {
                        let decoding = cb
                            .checked_mul(frames)
                            .and_then(|n| n.checked_add(max_frame_peak));
                        let finished = cb
                            .checked_mul(frames + 1)
                            .and_then(|n| n.checked_add(max_frame_raster));
                        match (decoding, finished) {
                            (Some(a), Some(b)) => Some(a.max(b)),
                            _ => None,
                        }
                    });
                    if peak.is_none_or(|n| n > MAX_PEAK_BYTES) {
                        return true;
                    }
                }
                false
            }
            _ => false,
        }
    });
    // ALPH after the image chunk is refused by the decoder
    // before any alpha plane exists, so the in-walk charge
    // (ALPH seen before its image) is the only order to bound.
    over
}

/// PNG budgets from IHDR geometry: bit depth (byte 24) and
/// color type (byte 25) fix the bytes per pixel, so the raw
/// inflated size is known before any IDAT is touched.
/// Interlace overhead is within the slack between this
/// estimate and the cap for in-budget images. Peak charges
/// every simultaneous buffer: inflated scanlines, the ARGB
/// raster, the decoder's prev/cur row copies (a 64M-wide
/// 1-row RGBA image otherwise peaks near 1 GiB), and its
/// retained IDAT copy. The IDAT total is also ratio-capped
/// against the inflated size: DEFLATE block floods (millions
/// of empty stored/fixed blocks, quadratic in the decoder's
/// stored-block copy) hide in IDAT far larger than the
/// scanlines it can legitimately encode -- a sane encoder
/// never expands past ~9/8 of raw.
fn png_over_budget(data: &[u8], w: u64, h: u64) -> bool {
    let (Some(&bit_depth), Some(&color_type)) = (data.get(24), data.get(25)) else {
        return false;
    };
    let channels: u64 = match color_type {
        0 | 3 => 1,
        2 => 3,
        4 => 2,
        6 => 4,
        _ => return false,
    };
    if !matches!(bit_depth, 1 | 2 | 4 | 8 | 16) {
        return false;
    }
    let row_bits = w
        .checked_mul(channels)
        .and_then(|n| n.checked_mul(u64::from(bit_depth)));
    let Some(row_bytes) = row_bits.map(|n| n.div_ceil(8)) else {
        return true;
    };
    let Some(inflated) = (row_bytes + 1).checked_mul(h) else {
        return true;
    };
    if inflated > MAX_INFLATED_BYTES {
        return true;
    }
    // Chunk walk: IDAT total and chunk count. Malformed
    // framing defers to the decoder (which refuses it), but
    // counts already accumulated still charge.
    let mut idat_total: u64 = 0;
    let mut chunks: u64 = 0;
    let mut pos = 8usize;
    while pos + 8 <= data.len() {
        chunks += 1;
        if chunks > 262_144 {
            return true;
        }
        let Some(len) = be_u32(data, pos).map(u64::from) else {
            break;
        };
        let Some(kind) = data.get(pos + 4..pos + 8) else {
            break;
        };
        if kind == b"IDAT" {
            idat_total = idat_total.saturating_add(len);
        }
        let Some(next) = (pos as u64).checked_add(12 + len) else {
            break;
        };
        if next > data.len() as u64 {
            break;
        }
        pos = next as usize;
        if kind == b"IEND" {
            break;
        }
    }
    if idat_total > inflated + inflated / 8 + 1024 * 1024 {
        return true;
    }
    let peak = inflated
        .checked_add(
            w.checked_mul(h)
                .and_then(|px| px.checked_mul(4))
                .unwrap_or(u64::MAX),
        )
        .and_then(|n| n.checked_add(row_bytes.saturating_mul(2)))
        .and_then(|n| n.checked_add(idat_total));
    peak.is_none_or(|n| n > MAX_PEAK_BYTES)
}

fn sniffed_source_over_cap(data: &[u8]) -> bool {
    // Dispatch order mirrors `decode_image`: JPEG/PNG/GIF/
    // WebP are checked before PDF there, and PDF before
    // SVG/BMP/PPM. `is_pdf` scans the first 1024 bytes, so a
    // BMP/PPM-prefixed PDF polyglot is rendered as a (bounded)
    // PDF page, never decoded as the sniffed raster --
    // refusing it here would be a false refusal. But the
    // exemption must not extend to the raster formats that
    // win dispatch over PDF: a GIF/PNG/WebP carrying "%PDF-"
    // in a comment/metadata chunk is decoded as that raster,
    // and exempting it bypassed every cap below.
    let raster_wins_over_pdf = data.starts_with(&[0xFF, 0xD8])
        || data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10])
        || data.starts_with(b"GIF87a")
        || data.starts_with(b"GIF89a")
        || (data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP");
    if !raster_wins_over_pdf && render::pdf::is_pdf(data) {
        return false;
    }
    if data.starts_with(&[0xFF, 0xD8]) && jpeg_over_budget(data) {
        return true;
    }
    let dims = sniff_source_dimensions(data);
    if let Some((w, h)) = dims {
        if dims_over_cap(w, h) {
            return true;
        }
        if data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) && png_over_budget(data, w, h) {
            return true;
        }
        if (data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a"))
            && gif_animation_over_budget(data, w * h)
        {
            return true;
        }
        // ASCII PPM/PGM: the decoder allocates a String per
        // sample token, so sample count is work, not just
        // geometry. Binary variants are input-linear and
        // keep the full source cap.
        if data.len() >= 2 && data[0] == b'P' && matches!(data[1], b'2' | b'3') && w * h > 8_000_000
        {
            return true;
        }
    }
    if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        // Inner-chunk/frame budgets apply even when the first
        // chunk declares no canvas (VP8/VP8L stills sniff
        // above; VP8X canvas is `dims`).
        if webp_over_budget(data, dims) {
            return true;
        }
    }
    false
}

fn decode_thumbnail(data: &[u8], cx: u32) -> Option<ThumbnailPixels> {
    let _in_flight = InFlightGuard::enter();
    // Mirror the platform stream cap in the decoder itself:
    // a future caller handing over unbounded bytes must not
    // reach the image codecs with them. An over-large `cx`
    // clamps to the cap (serving a 4096px thumbnail) instead
    // of failing the handler outright; the preview path
    // already clamps the same way.
    if cx == 0 || data.is_empty() || data.len() > windows_com::MAX_THUMBNAIL_STREAM_BYTES {
        return None;
    }
    let cx = cx.min(MAX_THUMBNAIL_CX);
    guarded(None, || {
        // Permit before sniffing: the header walks (JPEG
        // segments, PPM comments, GIF/WebP frame counts) scan
        // up to the 32 MiB stream, and that CPU belongs inside
        // the same concurrency bound as the decode itself.
        let _permit = DecodePermit::acquire()?;
        if sniffed_source_over_cap(data) {
            return None;
        }
        let image = render::image::decode_image(data).ok()?;
        if !source_geometry_ok(image.width, image.height, image.pixels.len()) {
            return None;
        }
        if image.width <= cx && image.height <= cx {
            // Already fits: move the raster instead of letting
            // `thumbnail` clone up to 16.7M px in the host.
            return thumbnail_pixels(image, cx);
        }
        thumbnail_pixels(image.thumbnail(cx, cx), cx)
    })
}

fn thumbnail_pixels(thumb: render::image::Image, cx: u32) -> Option<ThumbnailPixels> {
    // Exact geometry or failure: an inconsistent decoder buffer
    // must not be padded/truncated into a false-ready thumbnail,
    // and the result must fit the requested bound.
    if thumb.width == 0
        || thumb.height == 0
        || cx == 0
        || cx > MAX_THUMBNAIL_CX
        || thumb.width > cx
        || thumb.height > cx
        || thumb.pixels.len() > MAX_THUMBNAIL_PIXELS
        || (thumb.width as usize)
            .checked_mul(thumb.height as usize)
            .is_none_or(|n| n != thumb.pixels.len())
    {
        return None;
    }
    Some(ThumbnailPixels {
        width: thumb.width,
        height: thumb.height,
        argb: thumb.pixels,
    })
}

fn ensure_decoder_registered() {
    windows_com::set_thumbnail_decoder(decode_thumbnail);
}

/// Standard COM entry point: Explorer asks for the class
/// factory for our thumbnail-provider / preview-handler CLSID.
/// The decoder is registered first so both handlers can decode.
///
/// # Safety
/// `clsid`, `iid`, and `out` must be valid pointers per COM rules.
#[no_mangle]
pub unsafe extern "system" fn DllGetClassObject(
    clsid: *const Guid,
    iid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    // Guard first: the pointer-validation prologue is itself
    // executing DLL code a concurrent unload must not unmap.
    let _in_flight = InFlightGuard::enter();
    // Null/misaligned pointers are refused here, before any
    // registration side effect or platform dereference; a
    // merely dangling pointer remains the caller's COM
    // contract, as documented above.
    if out.is_null() || !(out as usize).is_multiple_of(std::mem::align_of::<*mut c_void>()) {
        return windows_com::E_POINTER;
    }
    // COM convention: `*out` is null on every failure path,
    // including the early refusals and panic fallback below
    // that never reach the platform (which also nulls it).
    // SAFETY: `out` is non-null and aligned, per the check
    // above and this fn's COM contract.
    unsafe { *out = std::ptr::null_mut() };
    if clsid.is_null()
        || iid.is_null()
        || !(clsid as usize).is_multiple_of(std::mem::align_of::<Guid>())
        || !(iid as usize).is_multiple_of(std::mem::align_of::<Guid>())
    {
        return windows_com::E_POINTER;
    }
    // Snapshot the CLSID once for the pin decision below.
    // SAFETY: `clsid` is non-null and aligned per the checks
    // above; reading it is under this fn's COM contract.
    let requested = unsafe { *clsid };
    let hr = guarded(windows_com::E_FAIL, || {
        ensure_decoder_registered();
        // SAFETY: forwarded under this fn's COM contract.
        unsafe { windows_com::dll_get_class_object(clsid, iid, out) }
    });
    // Enforce the out-parameter postcondition here rather
    // than trusting every platform path: failure must leave
    // `*out` null, and success with a null `*out` is a
    // false-ready factory, reported as failure. A produced
    // object on a failure path (e.g. a panic after the
    // platform set `*out`) must be Released, not merely
    // nulled -- nulling alone leaks the factory and its
    // object-count increment, pinning the DLL forever.
    // SAFETY: `out` is non-null and aligned, checked above;
    // a non-null `*out` is a COM object per the platform
    // contract, released through its IUnknown vtable.
    let produced = unsafe { *out };
    if hr >= 0 && produced.is_null() {
        return windows_com::E_FAIL;
    }
    if hr < 0 && !produced.is_null() {
        unsafe {
            let vtbl = *(produced as *const *const windows_com::IUnknownVtbl);
            ((*vtbl).release)(produced);
            *out = std::ptr::null_mut();
        }
        return hr;
    }
    if cfg!(windows) && requested == windows_com::CLSID_PREVIEW {
        // The preview window class points into this DLL for
        // the life of the process (see PREVIEW_PINNED). Pin
        // only once a preview factory has actually been
        // handed out -- a failed probe (wrong IID, panic)
        // creates no window class and must not pin the DLL
        // for the rest of a long-lived Explorer process. The
        // in-flight guard is still held here, so a concurrent
        // unload check cannot slip between success and pin.
        PREVIEW_PINNED.store(true, Ordering::SeqCst);
    }
    hr
}

/// Unload decision over two independently-read states:
/// in-flight/pin (`pinned`) and platform object/lock counts
/// (`platform`). The reads are not atomic, so a single
/// pinned->platform->pinned sequence can still return S_OK
/// while a factory created *and completed* between the
/// platform read and the final pin read is live (its
/// in-flight guard already dropped). Require a confirming
/// platform read after the pin re-check, and loop while the
/// state keeps changing; a call starting after the final
/// check is the loader's side of the DllCanUnloadNow
/// protocol, not closable here.
fn unload_decision(
    mut pinned: impl FnMut() -> bool,
    mut platform: impl FnMut() -> HResult,
) -> HResult {
    for _ in 0..4 {
        if pinned() {
            return windows_com::S_FALSE;
        }
        let hr = platform();
        if hr != windows_com::S_OK {
            return hr;
        }
        if pinned() {
            continue;
        }
        let hr = platform();
        if hr != windows_com::S_OK {
            return hr;
        }
        if !pinned() {
            return windows_com::S_OK;
        }
    }
    windows_com::S_FALSE
}

/// Standard COM entry point: `S_OK` when no provider/factory
/// objects or server locks remain and the DLL may unload.
#[no_mangle]
pub extern "system" fn DllCanUnloadNow() -> HResult {
    // On panic, S_FALSE (keep loaded) is the only safe answer:
    // unloading under live objects would dangle their vtables.
    // In-flight entry-point/decode calls also pin the DLL:
    // object/lock counts alone are zero while those execute.
    unload_decision(
        || PREVIEW_PINNED.load(Ordering::SeqCst) || IN_FLIGHT.load(Ordering::SeqCst) != 0,
        || guarded(windows_com::S_FALSE, windows_com::dll_can_unload_now),
    )
}

/// Standard COM entry point (`regsvr32 crabby_shell.dll`):
/// write the per-user handler registration pointing at this
/// DLL. See `platform::windows_com::dll_register_server`.
#[no_mangle]
pub extern "system" fn DllRegisterServer() -> HResult {
    let _in_flight = InFlightGuard::enter();
    guarded(windows_com::E_FAIL, windows_com::dll_register_server)
}

/// Standard COM entry point (`regsvr32 /u crabby_shell.dll`):
/// remove the handler registration. See
/// `platform::windows_com::dll_unregister_server`.
#[no_mangle]
pub extern "system" fn DllUnregisterServer() -> HResult {
    let _in_flight = InFlightGuard::enter();
    guarded(windows_com::E_FAIL, windows_com::dll_unregister_server)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// COM object/lock counts are process-global, so tests that
    /// create objects or assert on DllCanUnloadNow must not run
    /// concurrently with each other.
    pub(crate) static COM_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Minimal 2x1 24bpp BMP (red, green), bottom-up.
    fn tiny_bmp() -> Vec<u8> {
        let mut bmp = Vec::new();
        bmp.extend_from_slice(b"BM");
        bmp.extend_from_slice(&62u32.to_le_bytes()); // file size
        bmp.extend_from_slice(&[0; 4]); // reserved
        bmp.extend_from_slice(&54u32.to_le_bytes()); // pixel offset
        bmp.extend_from_slice(&40u32.to_le_bytes()); // DIB header size
        bmp.extend_from_slice(&2i32.to_le_bytes()); // width
        bmp.extend_from_slice(&1i32.to_le_bytes()); // height
        bmp.extend_from_slice(&1u16.to_le_bytes()); // planes
        bmp.extend_from_slice(&24u16.to_le_bytes()); // bpp
        bmp.extend_from_slice(&[0; 24]); // compression..colors
                                         // One row, BGR per pixel + 2 bytes padding to 4.
        bmp.extend_from_slice(&[0, 0, 255, 0, 255, 0, 0, 0]);
        bmp
    }

    #[test]
    fn decoder_decodes_and_never_upscales() {
        let pixels = decode_thumbnail(&tiny_bmp(), 256).expect("bmp decodes");
        assert_eq!((pixels.width, pixels.height), (2, 1));
        assert_eq!(pixels.argb, vec![0xffff_0000, 0xff00_ff00]);
        // cx smaller than the image scales down to fit.
        let small = decode_thumbnail(&tiny_bmp(), 1).expect("bmp decodes");
        assert_eq!((small.width, small.height), (1, 1));
        assert_eq!(small.argb.len(), 1);
    }

    #[test]
    fn decoder_rejects_garbage_and_zero_cx() {
        assert!(decode_thumbnail(b"not an image", 256).is_none());
        assert!(decode_thumbnail(&tiny_bmp(), 0).is_none());
        assert!(decode_thumbnail(&[], 256).is_none());
    }

    #[test]
    fn entry_points_are_callable_off_windows() {
        let _guard = COM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // On Windows these would touch the registry; the test
        // suite runs on Linux, where register/unregister are
        // E_NOTIMPL stubs and unload is S_OK (no live objects
        // created by this test).
        #[cfg(not(windows))]
        {
            assert_eq!(DllRegisterServer(), windows_com::E_NOTIMPL);
            assert_eq!(DllUnregisterServer(), windows_com::E_NOTIMPL);
        }
        let mut out: *mut c_void = std::ptr::null_mut();
        let hr = unsafe {
            DllGetClassObject(
                &windows_com::CLSID_THUMBNAIL,
                &windows_com::IID_ICLASS_FACTORY,
                &mut out,
            )
        };
        assert_eq!(hr, windows_com::S_OK);
        assert!(!out.is_null());
        assert_eq!(DllCanUnloadNow(), windows_com::S_FALSE);
        // Release the factory; now the DLL may unload
        // (COM_TEST_LOCK keeps other object-creating tests out).
        unsafe {
            let vtbl = *(out as *const *const windows_com::IClassFactoryVtbl);
            ((*vtbl).base.release)(out);
        }
        // Parallel decode tests hold in-flight guards briefly;
        // unload must become S_OK once they drain.
        let deadline = Instant::now() + Duration::from_secs(10);
        while DllCanUnloadNow() != windows_com::S_OK {
            assert!(Instant::now() < deadline, "DLL never became unloadable");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    #[test]
    fn preview_handler_creates_through_dll_entry_point() {
        let _guard = COM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // The preview CLSID must produce a real handler (not
        // E_NOTIMPL) with the decoder wired in by
        // DllGetClassObject, on any OS.
        let mut factory: *mut c_void = std::ptr::null_mut();
        let hr = unsafe {
            DllGetClassObject(
                &windows_com::CLSID_PREVIEW,
                &windows_com::IID_ICLASS_FACTORY,
                &mut factory,
            )
        };
        assert_eq!(hr, windows_com::S_OK);
        unsafe {
            let fvtbl = *(factory as *const *const windows_com::IClassFactoryVtbl);
            let mut handler: *mut c_void = std::ptr::null_mut();
            assert_eq!(
                ((*fvtbl).create_instance)(
                    factory,
                    std::ptr::null_mut(),
                    &windows_com::IID_IPREVIEW_HANDLER,
                    &mut handler,
                ),
                windows_com::S_OK
            );
            assert!(!handler.is_null());
            let hvtbl = *(handler as *const *const windows_com::IPreviewHandlerVtbl);
            // No Initialize yet: DoPreview fails cleanly.
            assert_eq!(((*hvtbl).do_preview)(handler), windows_com::E_FAIL);
            assert_eq!(((*hvtbl).unload)(handler), windows_com::S_OK);
            assert_eq!(((*hvtbl).base.release)(handler), 0);
            ((*fvtbl).base.release)(factory);
        }
    }

    #[test]
    fn proof43_thumbnail_rejects_inconsistent_pixels() {
        // A decoder image whose buffer does not match its geometry
        // must fail, not be padded/truncated into a false-ready
        // thumbnail.
        let short = render::image::Image {
            width: 2,
            height: 2,
            pixels: vec![0xff00_0000],
        };
        assert!(thumbnail_pixels(short, 256).is_none());
        let over = render::image::Image {
            width: 300,
            height: 1,
            pixels: vec![0; 300],
        };
        assert!(thumbnail_pixels(over, 256).is_none());
    }
    #[test]
    fn proof62_thumbnail_pixel_cap_regardless_of_cx() {
        // cx=u32::MAX must not bless an unbounded argb buffer.
        let huge = render::image::Image {
            width: 8192,
            height: 2049,
            pixels: vec![0; 8192 * 2049],
        };
        assert!(thumbnail_pixels(huge, u32::MAX).is_none());
        // Over-large cx clamps to the cap and still serves,
        // never upscaling past the source.
        let clamped = decode_thumbnail(&tiny_bmp(), u32::MAX).expect("cx clamps");
        assert_eq!((clamped.width, clamped.height), (2, 1));
    }
    #[test]
    fn panic_is_contained_at_ffi_boundary() {
        // A panicking decoder/platform call must become an
        // honest failure, not unwind into Explorer.
        assert_eq!(
            guarded(windows_com::E_FAIL, || panic!("boom")),
            windows_com::E_FAIL
        );
        assert_eq!(
            guarded(windows_com::S_FALSE, || panic!("boom")),
            windows_com::S_FALSE
        );
        assert!(guarded(None::<u32>, || panic!("boom")).is_none());
        assert_eq!(guarded(7, || 42), 42);
    }

    #[test]
    fn source_pixel_cap_and_geometry() {
        assert!(source_geometry_ok(2, 1, 2));
        assert!(!source_geometry_ok(0, 1, 0));
        assert!(!source_geometry_ok(2, 2, 3));
        // Over-cap source refused even if geometry is exact.
        assert!(!source_geometry_ok(8001, 8000, 8001 * 8000));
        assert!(source_geometry_ok(8000, 8000, 64_000_000));
    }

    #[test]
    fn decoder_mutation_truncation_sweep_never_panics() {
        let bmp = tiny_bmp();
        for cut in 0..=bmp.len() {
            if let Some(p) = decode_thumbnail(&bmp[..cut], 256) {
                assert_eq!(p.argb.len(), (p.width * p.height) as usize);
                assert!(p.width <= 256 && p.height <= 256);
            }
        }
        for i in 0..bmp.len() {
            for v in [0u8, 0xff, 0x80] {
                let mut m = bmp.clone();
                m[i] = v;
                if let Some(p) = decode_thumbnail(&m, 16) {
                    assert_eq!(p.argb.len(), (p.width * p.height) as usize);
                    assert!(p.width <= 16 && p.height <= 16 && p.width > 0 && p.height > 0);
                }
            }
        }
        // Hostile cx values never panic or upscale.
        for cx in [1, 2, 4096, 4097, u32::MAX] {
            let _ = decode_thumbnail(&bmp, cx);
        }
    }

    #[test]
    fn sniff_refuses_over_cap_before_decode() {
        // PNG IHDR 10000x10000 = 100M px: refused from the
        // header alone, no raster allocated.
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&10_000u32.to_be_bytes());
        png.extend_from_slice(&10_000u32.to_be_bytes());
        assert_eq!(sniff_source_dimensions(&png), Some((10_000, 10_000)));
        assert!(sniffed_source_over_cap(&png));
        assert!(decode_thumbnail(&png, 256).is_none());
        // Exactly at cap is not refused by the sniff.
        let mut at_cap = png.clone();
        at_cap[16..20].copy_from_slice(&8_000u32.to_be_bytes());
        at_cap[20..24].copy_from_slice(&8_000u32.to_be_bytes());
        assert!(!sniffed_source_over_cap(&at_cap));
        // GIF logical screen, BMP DIB, PPM tokens with comment.
        let mut gif = b"GIF89a".to_vec();
        gif.extend_from_slice(&9_000u16.to_le_bytes());
        gif.extend_from_slice(&9_000u16.to_le_bytes());
        assert!(sniffed_source_over_cap(&gif));
        let mut bmp = tiny_bmp();
        bmp[18..22].copy_from_slice(&10_000i32.to_le_bytes());
        bmp[22..26].copy_from_slice(&(-10_000i32).to_le_bytes());
        assert_eq!(sniff_source_dimensions(&bmp), Some((10_000, 10_000)));
        assert!(sniffed_source_over_cap(b"P6 # comment\n10000 10000\n255\n"));
        assert!(!sniffed_source_over_cap(b"P6\n2 1\n255\n123456"));
        // WebP VP8X canvas and VP8L packed dimensions.
        let mut webp = b"RIFF\x1e\0\0\0WEBPVP8X".to_vec();
        webp.extend_from_slice(&10u32.to_le_bytes());
        webp.extend_from_slice(&[0; 4]);
        webp.extend_from_slice(&[0xff, 0xff, 0x00]); // 65536-1
        webp.extend_from_slice(&[0xff, 0xff, 0x00]);
        assert_eq!(sniff_source_dimensions(&webp), Some((65_536, 65_536)));
        assert!(sniffed_source_over_cap(&webp));
    }

    #[test]
    fn sniff_jpeg_sof_and_no_entropy_spoof() {
        // SOI, APP0 segment, SOF0 9000x9000.
        let mut jpg = vec![0xFF, 0xD8, 0xFF, 0xE0, 0, 4, 1, 2];
        jpg.extend_from_slice(&[0xFF, 0xC0, 0, 11, 8]);
        jpg.extend_from_slice(&9_000u16.to_be_bytes());
        jpg.extend_from_slice(&9_000u16.to_be_bytes());
        assert_eq!(sniff_source_dimensions(&jpg), Some((9_000, 9_000)));
        assert!(sniffed_source_over_cap(&jpg));
        // SOS before SOF: marker-like entropy bytes are not
        // scanned for a spoofed SOF.
        let spoof = [
            0xFF, 0xD8, 0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 0x3F, 0, 0xFF, 0xC0, 0, 11, 8, 0x23, 0x28,
            0x23, 0x28,
        ];
        assert_eq!(sniff_source_dimensions(&spoof), None);
        // Truncated/ambiguous headers defer to the decoder.
        assert_eq!(sniff_source_dimensions(&[0xFF, 0xD8, 0xFF]), None);
        assert_eq!(sniff_source_dimensions(b"BM"), None);
        assert_eq!(sniff_source_dimensions(b"P6\n99999999999 1\n"), None);
    }

    #[test]
    fn decode_permits_bound_concurrency() {
        let first = DecodePermit::acquire_wait(Duration::from_secs(5));
        let second = DecodePermit::acquire_wait(Duration::from_secs(5));
        assert!(first.is_some() && second.is_some());
        // Slots exhausted (other tests may hold one briefly,
        // which only makes this stricter): bounded wait fails
        // honestly instead of queueing forever. If a parallel
        // test held a slot, first/second above already waited.
        if first.is_some() && second.is_some() {
            assert!(DecodePermit::acquire_wait(Duration::from_millis(20)).is_none());
        }
        drop(first);
        assert!(DecodePermit::acquire_wait(Duration::from_secs(5)).is_some());
    }

    #[test]
    fn class_object_refuses_null_and_misaligned_pointers() {
        let mut out: *mut c_void = std::ptr::null_mut();
        unsafe {
            assert_eq!(
                DllGetClassObject(std::ptr::null(), &windows_com::IID_ICLASS_FACTORY, &mut out),
                windows_com::E_POINTER
            );
            assert_eq!(
                DllGetClassObject(
                    &windows_com::CLSID_THUMBNAIL,
                    &windows_com::IID_ICLASS_FACTORY,
                    std::ptr::null_mut()
                ),
                windows_com::E_POINTER
            );
            let bytes = [0u8; 32];
            let misaligned = bytes.as_ptr().add(1) as *const Guid;
            assert_eq!(
                DllGetClassObject(misaligned, &windows_com::IID_ICLASS_FACTORY, &mut out),
                windows_com::E_POINTER
            );
        }
        assert!(out.is_null());
    }

    #[test]
    fn proof85_thumbnail_cx_bound_enforced_in_helper() {
        let img = render::image::Image {
            width: 2,
            height: 1,
            pixels: vec![0, 0],
        };
        assert!(thumbnail_pixels(img.clone(), 0).is_none());
        assert!(thumbnail_pixels(img, MAX_THUMBNAIL_CX + 1).is_none());
    }
}

#[cfg(test)]
mod proof169_tests {
    use super::*;

    #[test]
    fn proof169_thumbnail_data_cap_mirrors_stream_cap() {
        // The platform stream read caps at 32 MiB; the decoder
        // itself must refuse larger input rather than decode
        // whatever a future caller hands it.
        let mut bmp = Vec::new();
        bmp.extend_from_slice(b"BM");
        bmp.extend_from_slice(&62u32.to_le_bytes());
        bmp.extend_from_slice(&[0; 4]);
        bmp.extend_from_slice(&54u32.to_le_bytes());
        bmp.extend_from_slice(&40u32.to_le_bytes());
        bmp.extend_from_slice(&2i32.to_le_bytes());
        bmp.extend_from_slice(&1i32.to_le_bytes());
        bmp.extend_from_slice(&1u16.to_le_bytes());
        bmp.extend_from_slice(&24u16.to_le_bytes());
        bmp.extend_from_slice(&[0; 24]);
        bmp.extend_from_slice(&[0, 0, 255, 0, 255, 0, 0, 0]);
        assert!(decode_thumbnail(&bmp, 256).is_some());
        bmp.resize(32 * 1024 * 1024 + 1, 0);
        let len = bmp.len() as u32;
        bmp[2..6].copy_from_slice(&len.to_le_bytes());
        assert!(decode_thumbnail(&bmp, 256).is_none());
    }
}

#[cfg(test)]
mod shelldll3_tests {
    use super::*;

    fn gif_with_frames(w: u16, h: u16, frames: usize) -> Vec<u8> {
        let mut gif = b"GIF89a".to_vec();
        gif.extend_from_slice(&w.to_le_bytes());
        gif.extend_from_slice(&h.to_le_bytes());
        gif.extend_from_slice(&[0, 0, 0]); // packed, bg, aspect
        for _ in 0..frames {
            gif.push(0x2C);
            gif.extend_from_slice(&0u16.to_le_bytes()); // left
            gif.extend_from_slice(&0u16.to_le_bytes()); // top
            gif.extend_from_slice(&1u16.to_le_bytes()); // width
            gif.extend_from_slice(&1u16.to_le_bytes()); // height
            gif.push(0); // packed: no local table
            gif.push(2); // LZW minimum code size
            gif.extend_from_slice(&[1, 0, 0]); // sub-block + terminator
        }
        gif.push(0x3B);
        gif
    }

    fn riff_chunk(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = kind.to_vec();
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(payload);
        if payload.len() & 1 == 1 {
            out.push(0);
        }
        out
    }

    fn webp(chunks: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = chunks.concat();
        let mut out = b"RIFF".to_vec();
        out.extend_from_slice(&((body.len() + 4) as u32).to_le_bytes());
        out.extend_from_slice(b"WEBP");
        out.extend_from_slice(&body);
        out
    }

    fn vp8x(canvas_w: u32, canvas_h: u32, flags: u8) -> Vec<u8> {
        let mut payload = vec![flags, 0, 0, 0];
        payload.extend_from_slice(&(canvas_w - 1).to_le_bytes()[..3]);
        payload.extend_from_slice(&(canvas_h - 1).to_le_bytes()[..3]);
        riff_chunk(b"VP8X", &payload)
    }

    fn vp8l(w: u32, h: u32) -> Vec<u8> {
        let bits = (w - 1) | ((h - 1) << 14);
        let mut payload = vec![0x2f];
        payload.extend_from_slice(&bits.to_le_bytes());
        riff_chunk(b"VP8L", &payload)
    }

    #[test]
    fn animated_gif_composited_budget_refused_pre_decode() {
        // 1000x1000 canvas: 64 frames = 64M composited px is
        // at budget; 65 frames would retain >256 MiB of
        // full-canvas clones for a first-frame thumbnail.
        assert!(!sniffed_source_over_cap(&gif_with_frames(1000, 1000, 64)));
        assert!(sniffed_source_over_cap(&gif_with_frames(1000, 1000, 65)));
        assert!(decode_thumbnail(&gif_with_frames(1000, 1000, 65), 256).is_none());
        // Extension blocks are walked, not mistaken for frames.
        let mut gif = gif_with_frames(1000, 1000, 1);
        let trailer = gif.pop();
        gif.extend_from_slice(&[0x21, 0xFE, 3, b'a', b'b', b'c', 0]);
        gif.push(trailer.unwrap());
        assert!(!sniffed_source_over_cap(&gif));
    }

    #[test]
    fn webp_inner_dimensions_and_animation_budget() {
        // VP8X canvas 1x1 hiding a 10000x10000 VP8L: the
        // decoder would allocate the inner raster before the
        // canvas-mismatch check; the sniff refuses it first.
        let hidden = webp(&[vp8x(1, 1, 0), vp8l(10_000, 10_000)]);
        assert!(sniffed_source_over_cap(&hidden));
        assert!(decode_thumbnail(&hidden, 256).is_none());
        // Matching inner dimensions pass the sniff.
        let honest = webp(&[vp8x(16, 16, 0), vp8l(16, 16)]);
        assert!(!sniffed_source_over_cap(&honest));
        // Animated: 1000x1000 canvas, ANMF frames past the
        // composited budget refuse; at budget passes.
        let frame = |w: u32, h: u32| {
            let mut payload = vec![0u8; 16];
            payload.extend_from_slice(&vp8l(w, h));
            riff_chunk(b"ANMF", &payload)
        };
        let mut chunks = vec![vp8x(1000, 1000, 0x02)];
        chunks.extend((0..64).map(|_| frame(1, 1)));
        assert!(!sniffed_source_over_cap(&webp(&chunks)));
        chunks.push(frame(1, 1));
        assert!(sniffed_source_over_cap(&webp(&chunks)));
        // A single ANMF hiding an over-cap inner image refuses
        // even inside the frame budget.
        let hidden_frame = webp(&[vp8x(16, 16, 0x02), frame(10_000, 10_000)]);
        assert!(sniffed_source_over_cap(&hidden_frame));
    }

    #[test]
    fn png_inflated_byte_budget() {
        let png = |bit_depth: u8, color_type: u8| {
            let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
            png.extend_from_slice(&13u32.to_be_bytes());
            png.extend_from_slice(b"IHDR");
            png.extend_from_slice(&8_000u32.to_be_bytes());
            png.extend_from_slice(&8_000u32.to_be_bytes());
            png.extend_from_slice(&[bit_depth, color_type, 0, 0, 0]);
            png
        };
        // 64M px is at the pixel cap, but RGBA16 inflates to
        // ~512 MiB of scanlines: refused from IHDR alone.
        assert!(sniffed_source_over_cap(&png(16, 6)));
        // RGBA8 (~256 MB inflated) and gray16 pass the sniff.
        assert!(!sniffed_source_over_cap(&png(8, 6)));
        assert!(!sniffed_source_over_cap(&png(16, 0)));
    }

    #[test]
    fn pdf_polyglot_not_refused_as_bmp() {
        // Dispatch checks PDF before BMP: a BM-prefixed file
        // carrying %PDF-1.7 in the first 1024 bytes renders
        // as a bounded PDF page, so the BMP sniff must not
        // refuse it for its forged DIB dimensions.
        let mut data = vec![0u8; 64];
        data[0..2].copy_from_slice(b"BM");
        data[14..18].copy_from_slice(&40u32.to_le_bytes());
        data[18..22].copy_from_slice(&10_000i32.to_le_bytes());
        data[22..26].copy_from_slice(&10_000i32.to_le_bytes());
        assert!(sniffed_source_over_cap(&data));
        data[32..40].copy_from_slice(b"%PDF-1.7");
        assert!(!sniffed_source_over_cap(&data));
    }

    #[test]
    fn class_object_failure_nulls_out_and_in_flight_pins_dll() {
        let sentinel = 0x1234usize as *mut c_void;
        let mut out = sentinel;
        let bytes = [0u8; 32];
        let misaligned = unsafe { bytes.as_ptr().add(1) } as *const Guid;
        let hr =
            unsafe { DllGetClassObject(misaligned, &windows_com::IID_ICLASS_FACTORY, &mut out) };
        assert_eq!(hr, windows_com::E_POINTER);
        assert!(out.is_null(), "failure path must null *out");
        // An in-flight call pins the DLL against unload even
        // with no live objects.
        let guard = InFlightGuard::enter();
        assert_eq!(DllCanUnloadNow(), windows_com::S_FALSE);
        drop(guard);
    }
}

#[cfg(test)]
mod shelldll4_tests {
    use super::*;

    fn riff_chunk(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = kind.to_vec();
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(payload);
        if payload.len() & 1 == 1 {
            out.push(0);
        }
        out
    }

    fn webp(chunks: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = chunks.concat();
        let mut out = b"RIFF".to_vec();
        out.extend_from_slice(&((body.len() + 4) as u32).to_le_bytes());
        out.extend_from_slice(b"WEBP");
        out.extend_from_slice(&body);
        out
    }

    fn vp8x(canvas_w: u32, canvas_h: u32, flags: u8) -> Vec<u8> {
        let mut payload = vec![flags, 0, 0, 0];
        payload.extend_from_slice(&(canvas_w - 1).to_le_bytes()[..3]);
        payload.extend_from_slice(&(canvas_h - 1).to_le_bytes()[..3]);
        riff_chunk(b"VP8X", &payload)
    }

    fn vp8(w: u32, h: u32) -> Vec<u8> {
        let mut payload = vec![0, 0, 0, 0x9d, 0x01, 0x2a];
        payload.extend_from_slice(&(w as u16).to_le_bytes());
        payload.extend_from_slice(&(h as u16).to_le_bytes());
        riff_chunk(b"VP8 ", &payload)
    }

    fn gif(canvas: u16, disposal: Option<u8>, comment: Option<&[u8]>) -> Vec<u8> {
        let mut gif = b"GIF89a".to_vec();
        gif.extend_from_slice(&canvas.to_le_bytes());
        gif.extend_from_slice(&canvas.to_le_bytes());
        gif.extend_from_slice(&[0, 0, 0]);
        if let Some(text) = comment {
            gif.extend_from_slice(&[0x21, 0xFE, text.len() as u8]);
            gif.extend_from_slice(text);
            gif.push(0);
        }
        if let Some(d) = disposal {
            gif.extend_from_slice(&[0x21, 0xF9, 4, d << 2, 0, 0, 0, 0]);
        }
        gif.push(0x2C);
        gif.extend_from_slice(&0u16.to_le_bytes());
        gif.extend_from_slice(&0u16.to_le_bytes());
        gif.extend_from_slice(&1u16.to_le_bytes());
        gif.extend_from_slice(&1u16.to_le_bytes());
        gif.push(0);
        gif.push(2);
        gif.extend_from_slice(&[1, 0, 0, 0x3B]);
        gif
    }

    #[test]
    fn pdf_polyglot_exemption_scoped_to_bmp_ppm() {
        // GIF/PNG/WebP win dispatch over PDF: a "%PDF-" string
        // in a comment/metadata chunk must not exempt an
        // over-cap raster from the sniff.
        let gif = gif(10_000, None, Some(b"%PDF-1.7"));
        assert!(sniffed_source_over_cap(&gif));
        assert!(decode_thumbnail(&gif, 256).is_none());
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&10_000u32.to_be_bytes());
        png.extend_from_slice(&10_000u32.to_be_bytes());
        png.extend_from_slice(&[8, 6, 0, 0, 0]);
        png.extend_from_slice(b"%PDF-1.7");
        assert!(sniffed_source_over_cap(&png));
        let webp = webp(&[vp8x(10_000, 10_000, 0), riff_chunk(b"EXIF", b"%PDF-1.7")]);
        assert!(sniffed_source_over_cap(&webp));
    }

    #[test]
    fn gif_disposal3_saved_canvas_charged_to_peak() {
        // 8000x8000 canvas is at the source cap: canvas +
        // frame clone peaks at the 512 MiB ceiling and passes;
        // disposal 3 adds the saved canvas (768 MiB) and is
        // refused before any raster exists.
        assert!(!sniffed_source_over_cap(&gif(8_000, None, None)));
        assert!(!sniffed_source_over_cap(&gif(8_000, Some(2), None)));
        assert!(sniffed_source_over_cap(&gif(8_000, Some(3), None)));
        assert!(decode_thumbnail(&gif(8_000, Some(3), None), 256).is_none());
    }

    #[test]
    fn webp_alph_raster_charged_to_peak() {
        // Still 8000x8000 VP8 (256 MiB raster): raw ALPH adds
        // a 64 MiB plane and passes; compressed ALPH adds its
        // VP8L raster + predictor twin (512 MiB) and refuses.
        let raw = webp(&[
            vp8x(8_000, 8_000, 0x10),
            riff_chunk(b"ALPH", &[0]),
            vp8(8_000, 8_000),
        ]);
        assert!(!sniffed_source_over_cap(&raw));
        let compressed = webp(&[
            vp8x(8_000, 8_000, 0x10),
            riff_chunk(b"ALPH", &[1]),
            vp8(8_000, 8_000),
        ]);
        assert!(sniffed_source_over_cap(&compressed));
        // Animated: one full-canvas frame with compressed
        // ALPH peaks past the ceiling during frame decode.
        let mut frame_payload = vec![0u8; 16];
        frame_payload[6..9].copy_from_slice(&7_999u32.to_le_bytes()[..3]);
        frame_payload[9..12].copy_from_slice(&7_999u32.to_le_bytes()[..3]);
        frame_payload.extend_from_slice(&riff_chunk(b"ALPH", &[1]));
        frame_payload.extend_from_slice(&vp8(8_000, 8_000));
        let anim = webp(&[
            vp8x(8_000, 8_000, 0x12),
            riff_chunk(b"ANIM", &[0; 6]),
            riff_chunk(b"ANMF", &frame_payload),
        ]);
        assert!(sniffed_source_over_cap(&anim));
    }

    fn jpeg_gray(w: u16, h: u16, scans: usize) -> Vec<u8> {
        let mut jpg = vec![0xFF, 0xD8, 0xFF, 0xC0];
        jpg.extend_from_slice(&11u16.to_be_bytes());
        jpg.push(8);
        jpg.extend_from_slice(&h.to_be_bytes());
        jpg.extend_from_slice(&w.to_be_bytes());
        jpg.push(1);
        jpg.extend_from_slice(&[1, 0x11, 0]);
        for _ in 0..scans {
            jpg.extend_from_slice(&[0xFF, 0xDA]);
            jpg.extend_from_slice(&8u16.to_be_bytes());
            jpg.extend_from_slice(&[1, 1, 0, 0, 63, 0]);
            jpg.push(0x00); // one entropy byte
        }
        jpg
    }

    #[test]
    fn jpeg_peak_and_scan_work_budgets() {
        // Grayscale 8000x8000 passes the dimension cap but
        // coefficients (256 MiB) + plane (64 MiB) + raster
        // (256 MiB) peak past the ceiling.
        assert!(sniffed_source_over_cap(&jpeg_gray(8_000, 8_000, 1)));
        assert!(!sniffed_source_over_cap(&jpeg_gray(4_000, 4_000, 1)));
        // Progressive scan work: 4000x4000 grayscale is
        // 250k blocks; 128 scans is at budget, 129 over.
        assert!(!sniffed_source_over_cap(&jpeg_gray(4_000, 4_000, 128)));
        assert!(sniffed_source_over_cap(&jpeg_gray(4_000, 4_000, 129)));
    }

    #[test]
    fn decode_permit_fifo_no_barging_and_timeout_advance() {
        use std::sync::mpsc;
        let gate: &'static DecodeGate = Box::leak(Box::new(DecodeGate {
            slots: Mutex::new(DecodeSlots::default()),
            cvar: Condvar::new(),
        }));
        let held1 = DecodePermit::acquire_from(gate, Duration::from_secs(5)).unwrap();
        let held2 = DecodePermit::acquire_from(gate, Duration::from_secs(5)).unwrap();
        let (tx, rx) = mpsc::channel::<u32>();
        let spawn_waiter = |id: u32, wait: Duration| {
            let tx = tx.clone();
            std::thread::spawn(move || {
                if let Some(_permit) = DecodePermit::acquire_from(gate, wait) {
                    let _ = tx.send(id);
                    std::thread::sleep(Duration::from_millis(150));
                } else {
                    let _ = tx.send(100 + id);
                }
            })
        };
        let wait_queued = |n: usize| {
            let deadline = Instant::now() + Duration::from_secs(5);
            while gate.slots.lock().unwrap().waiting != n {
                assert!(Instant::now() < deadline, "waiters never queued");
                std::thread::sleep(Duration::from_millis(2));
            }
        };
        // Waiter 2 times out while queued behind waiter 1
        // (abandoned ticket); waiter 3 queues behind it.
        let w1 = spawn_waiter(1, Duration::from_secs(5));
        wait_queued(1);
        let w2 = spawn_waiter(2, Duration::from_millis(80));
        wait_queued(2);
        let w3 = spawn_waiter(3, Duration::from_secs(5));
        wait_queued(3);
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), 102);
        // Freeing one slot admits the head (waiter 1), never a
        // later arrival; waiter 3 follows after waiter 1,
        // skipping waiter 2's abandoned ticket.
        drop(held1);
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), 1);
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), 3);
        drop(held2);
        for w in [w1, w2, w3] {
            w.join().unwrap();
        }
    }

    #[test]
    fn class_object_unknown_clsid_nulls_out_and_preview_pin_is_windows_only() {
        let _guard = crate::tests::COM_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let unknown = Guid::new(0xdead_beef, 0, 0, [0; 8]);
        let mut out = 0x1234usize as *mut c_void;
        let hr = unsafe { DllGetClassObject(&unknown, &windows_com::IID_ICLASS_FACTORY, &mut out) };
        assert_ne!(hr, windows_com::S_OK);
        assert!(out.is_null());
        // Off Windows there is no preview window class to
        // protect, so handing out the preview factory must
        // not pin the DLL forever.
        #[cfg(not(windows))]
        {
            let mut factory: *mut c_void = std::ptr::null_mut();
            let hr = unsafe {
                DllGetClassObject(
                    &windows_com::CLSID_PREVIEW,
                    &windows_com::IID_ICLASS_FACTORY,
                    &mut factory,
                )
            };
            assert_eq!(hr, windows_com::S_OK);
            assert!(!PREVIEW_PINNED.load(Ordering::SeqCst));
            unsafe {
                let vtbl = *(factory as *const *const windows_com::IClassFactoryVtbl);
                ((*vtbl).base.release)(factory);
            }
        }
    }
}

#[cfg(test)]
mod shelldll5_tests {
    use super::*;

    fn pack_bits(bits: &[(u32, u32)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cur = 0u32;
        let mut len = 0u32;
        for &(value, n) in bits {
            cur |= value << len;
            len += n;
            while len >= 8 {
                out.push(cur as u8);
                cur >>= 8;
                len -= 8;
            }
        }
        if len > 0 {
            out.push(cur as u8);
        }
        out
    }

    #[test]
    fn unload_decision_rechecks_platform_after_pin() {
        // Factory created and completed between the platform
        // read and the pin re-check: confirming platform read
        // sees it and unload is refused.
        let mut platform_calls = 0;
        let hr = unload_decision(
            || false,
            || {
                platform_calls += 1;
                if platform_calls == 1 {
                    windows_com::S_OK
                } else {
                    windows_com::S_FALSE
                }
            },
        );
        assert_eq!(hr, windows_com::S_FALSE);
        // Stable zero state unloads; pinned never does.
        assert_eq!(
            unload_decision(|| false, || windows_com::S_OK),
            windows_com::S_OK
        );
        assert_eq!(
            unload_decision(|| true, || windows_com::S_OK),
            windows_com::S_FALSE
        );
    }

    #[test]
    fn gif_clear_code_flood_and_payload_peak() {
        let gif = |canvas: u16, payload: &[u8]| {
            let mut gif = b"GIF89a".to_vec();
            gif.extend_from_slice(&canvas.to_le_bytes());
            gif.extend_from_slice(&canvas.to_le_bytes());
            gif.extend_from_slice(&[0, 0, 0]);
            gif.push(0x2C);
            gif.extend_from_slice(&0u16.to_le_bytes());
            gif.extend_from_slice(&0u16.to_le_bytes());
            gif.extend_from_slice(&1u16.to_le_bytes());
            gif.extend_from_slice(&1u16.to_le_bytes());
            gif.push(0);
            gif.push(2); // LZW minimum code size
            for chunk in payload.chunks(255) {
                gif.push(chunk.len() as u8);
                gif.extend_from_slice(chunk);
            }
            gif.push(0);
            gif.push(0x3B);
            gif
        };
        // 100 clear codes (3 bits each, code 4) before the
        // single pixel: dictionary-reset flood, refused.
        let mut bits: Vec<(u32, u32)> = (0..100).map(|_| (4, 3)).collect();
        bits.push((0, 3)); // literal
        bits.push((5, 3)); // EOI
        assert!(sniffed_source_over_cap(&gif(1, &pack_bits(&bits))));
        // A leading clear + literal + EOI is legitimate.
        let ok = pack_bits(&[(4, 3), (0, 3), (5, 3)]);
        assert!(!sniffed_source_over_cap(&gif(1, &ok)));
        // At-cap canvas plus a 26 MiB compressed payload copy
        // held through compositing breaks the peak ceiling.
        assert!(sniffed_source_over_cap(&gif(
            8_000,
            &vec![0u8; 26 * 1024 * 1024]
        )));
    }

    fn riff_chunk(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = kind.to_vec();
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(payload);
        if payload.len() & 1 == 1 {
            out.push(0);
        }
        out
    }

    fn webp(chunks: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = chunks.concat();
        let mut out = b"RIFF".to_vec();
        out.extend_from_slice(&((body.len() + 4) as u32).to_le_bytes());
        out.extend_from_slice(b"WEBP");
        out.extend_from_slice(&body);
        out
    }

    fn vp8x(canvas: u32, flags: u8) -> Vec<u8> {
        let mut payload = vec![flags, 0, 0, 0];
        payload.extend_from_slice(&(canvas - 1).to_le_bytes()[..3]);
        payload.extend_from_slice(&(canvas - 1).to_le_bytes()[..3]);
        riff_chunk(b"VP8X", &payload)
    }

    fn vp8(dim: u32) -> Vec<u8> {
        let mut payload = vec![0, 0, 0, 0x9d, 0x01, 0x2a];
        payload.extend_from_slice(&(dim as u16).to_le_bytes());
        payload.extend_from_slice(&(dim as u16).to_le_bytes());
        riff_chunk(b"VP8 ", &payload)
    }

    #[test]
    fn webp_subtract_green_repeat_and_frame_clone_peak() {
        // VP8L 16x16 with two subtract-green transforms
        // (present=1, kind=2, twice): spec allows each
        // transform once; repeats are the flood shape.
        let vp8l = |transforms: &[(u32, u32)]| {
            let mut payload = vec![0x2f];
            let bits = 15u32 | (15 << 14);
            payload.extend_from_slice(&bits.to_le_bytes());
            payload.extend_from_slice(&pack_bits(transforms));
            riff_chunk(b"VP8L", &payload)
        };
        let repeat = webp(&[vp8l(&[(1, 1), (2, 2), (1, 1), (2, 2), (0, 1)])]);
        assert!(sniffed_source_over_cap(&repeat));
        let single = webp(&[vp8l(&[(1, 1), (2, 2), (0, 1), (0, 1), (0, 1)])]);
        assert!(!sniffed_source_over_cap(&single));
        // One full-canvas animated VP8 frame: canvas + frame
        // raster + retained clone peak at three rasters.
        let frame = |canvas: u32| {
            let mut payload = vec![0u8; 16];
            payload[6..9].copy_from_slice(&(canvas - 1).to_le_bytes()[..3]);
            payload[9..12].copy_from_slice(&(canvas - 1).to_le_bytes()[..3]);
            payload.extend_from_slice(&vp8(canvas));
            riff_chunk(b"ANMF", &payload)
        };
        let big = webp(&[
            vp8x(8_000, 0x02),
            riff_chunk(b"ANIM", &[0; 6]),
            frame(8_000),
        ]);
        assert!(sniffed_source_over_cap(&big));
        let small = webp(&[
            vp8x(4_000, 0x02),
            riff_chunk(b"ANIM", &[0; 6]),
            frame(4_000),
        ]);
        assert!(!sniffed_source_over_cap(&small));
    }

    #[test]
    fn png_wide_row_peak_and_idat_ratio() {
        let png = |w: u32, h: u32, idat_len: usize| {
            let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
            png.extend_from_slice(&13u32.to_be_bytes());
            png.extend_from_slice(b"IHDR");
            png.extend_from_slice(&w.to_be_bytes());
            png.extend_from_slice(&h.to_be_bytes());
            png.extend_from_slice(&[8, 6, 0, 0, 0]);
            png.extend_from_slice(&[0; 4]); // CRC (sniff does not check)
            if idat_len > 0 {
                png.extend_from_slice(&(idat_len as u32).to_be_bytes());
                png.extend_from_slice(b"IDAT");
                png.resize(png.len() + idat_len + 4, 0);
            }
            png
        };
        // 64M-wide single row: inflated + raster + two row
        // copies peak near 1 GiB despite the pixel cap.
        assert!(sniffed_source_over_cap(&png(64_000_000, 1, 0)));
        assert!(!sniffed_source_over_cap(&png(8_000, 8_000, 0)));
        // IDAT far larger than the scanlines it encodes is
        // the DEFLATE empty-block flood shape.
        assert!(sniffed_source_over_cap(&png(1, 1, 2 * 1024 * 1024)));
        assert!(!sniffed_source_over_cap(&png(1, 1, 64)));
    }

    #[test]
    fn jpeg_per_component_scan_charge_and_segment_cap() {
        // 4 components, 4000x4000, sampling 1x1: 250k blocks
        // each. 44 single-component scans visit 11M blocks
        // (inside budget); 44 interleaved scans visit 44M.
        let jpeg = |interleaved: bool| {
            let mut jpg = vec![0xFF, 0xD8, 0xFF, 0xC2];
            jpg.extend_from_slice(&20u16.to_be_bytes());
            jpg.push(8);
            jpg.extend_from_slice(&4_000u16.to_be_bytes());
            jpg.extend_from_slice(&4_000u16.to_be_bytes());
            jpg.push(4);
            for id in 1..=4u8 {
                jpg.extend_from_slice(&[id, 0x11, 0]);
            }
            for scan in 0..44u8 {
                jpg.extend_from_slice(&[0xFF, 0xDA]);
                if interleaved {
                    jpg.extend_from_slice(&14u16.to_be_bytes());
                    jpg.push(4);
                    for id in 1..=4u8 {
                        jpg.extend_from_slice(&[id, 0]);
                    }
                } else {
                    jpg.extend_from_slice(&8u16.to_be_bytes());
                    jpg.push(1);
                    jpg.extend_from_slice(&[scan % 4 + 1, 0]);
                }
                jpg.extend_from_slice(&[0, 63, 0]);
                jpg.push(0x00); // entropy byte
            }
            jpg
        };
        assert!(!sniffed_source_over_cap(&jpeg(false)));
        assert!(sniffed_source_over_cap(&jpeg(true)));
        // Segment flood: tiny COM segments, no scans at all.
        let mut flood = vec![0xFF, 0xD8];
        for _ in 0..10_001 {
            flood.extend_from_slice(&[0xFF, 0xFE, 0, 2]);
        }
        assert!(sniffed_source_over_cap(&flood));
    }

    #[test]
    fn ppm_ascii_work_cap() {
        assert!(sniffed_source_over_cap(b"P3\n4000 4000\n255\n"));
        assert!(!sniffed_source_over_cap(b"P6\n4000 4000\n255\n"));
        assert!(!sniffed_source_over_cap(b"P2\n2000 2000\n255\n"));
    }
}
