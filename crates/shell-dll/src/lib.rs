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
/// can hold the 32 MiB stream plus up to `MAX_PEAK_BYTES`
/// (512 MiB) of decoder buffers in the host process. Bound
/// in-flight decodes by weight so a folder of hostile images
/// cannot multiply that by the thread count: the gate has
/// two slots, a decode whose sniffed peak (plus its stream
/// buffer) passes half the ceiling takes both slots, and
/// lighter decodes share. The host-wide decoder peak is
/// therefore the same 512 MiB ceiling, not twice it.
/// Excess callers wait briefly, then fail honestly (Explorer
/// falls back) instead of queueing forever behind a stuck
/// decode. The waiter queue is capped too: every waiter
/// already holds its <=32 MiB stream buffer (read by the
/// platform before calling us), so an unbounded queue is
/// itself the multiplication this bound exists to stop --
/// callers past the cap fail immediately. Header sniffing
/// runs under its own two-slot gate before the weighted
/// decode gate, so sniff CPU is bounded the same way.
const MAX_CONCURRENT_DECODES: usize = 2;
const HEAVY_DECODE_BYTES: u64 = MAX_PEAK_BYTES / 2;
/// Out-of-order finishes tolerated before non-head tickets
/// stop bypassing a descheduled head: without this bound a
/// stuck head let `finished` (and its linear scans under
/// the gate mutex) grow without limit.
const MAX_GATE_BYPASS: usize = 8;
/// Waiters per gate. Every waiter already holds its stream
/// buffer (<=32 MiB, read by the platform before calling
/// us), and there are two gates, so the queue cap bounds
/// in-system stream buffers at (2 active + 4 waiting) per
/// gate. Honest limit: those waiter buffers sit *beside*
/// the active decode peak, and caller threads that have
/// read a stream but not yet reached a gate are bounded
/// only by the host's own thread count -- the gate bounds
/// decoder work, not total resident stream bytes. Callers
/// past the cap fail immediately and Explorer falls back.
const MAX_DECODE_WAITERS: usize = 4;
/// Light decodes allowed to bypass a queued heavy head
/// that cannot run in the free slot(s): without this, a
/// weight-2 head behind one active light decode idled the
/// second slot while every queued light timed out beside
/// it. Bounded per head so the heavy decode is delayed by
/// at most a few light decodes, never starved outright.
const MAX_HEAVY_HEAD_BYPASS: usize = 4;
const DECODE_WAIT: Duration = Duration::from_secs(5);

#[derive(Default)]
struct DecodeSlots {
    active_weight: usize,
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
    /// Weights of queued tickets (at most MAX_DECODE_WAITERS
    /// entries), so admission can tell whether the head
    /// ticket can run in the free slots at all.
    queued_weights: Vec<(u64, usize, Instant)>,
    /// Light bypasses already granted past the current head.
    head_bypasses: usize,
}

impl DecodeSlots {
    fn advance_head(&mut self) {
        self.head_bypasses = 0;
        self.head_ticket = self.head_ticket.wrapping_add(1);
        while let Some(i) = self.finished.iter().position(|t| *t == self.head_ticket) {
            self.finished.swap_remove(i);
            self.head_ticket = self.head_ticket.wrapping_add(1);
        }
        if self.finished.is_empty() && self.finished.capacity() > 64 {
            self.finished.shrink_to_fit();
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
        active_weight: 0,
        waiting: 0,
        next_ticket: 0,
        head_ticket: 0,
        finished: Vec::new(),
        queued_weights: Vec::new(),
        head_bypasses: 0,
    }),
    cvar: Condvar::new(),
};

static SNIFF_GATE: DecodeGate = DecodeGate {
    slots: Mutex::new(DecodeSlots {
        active_weight: 0,
        waiting: 0,
        next_ticket: 0,
        head_ticket: 0,
        finished: Vec::new(),
        queued_weights: Vec::new(),
        head_bypasses: 0,
    }),
    cvar: Condvar::new(),
};

#[must_use = "dropping the permit immediately frees the decode slot"]
struct DecodePermit {
    gate: &'static DecodeGate,
    weight: usize,
}

impl DecodePermit {
    fn acquire_sniff() -> Option<Self> {
        Self::acquire_from(&SNIFF_GATE, DECODE_WAIT, 1)
    }

    fn acquire_decode(weight: usize) -> Option<Self> {
        Self::acquire_from(&DECODE_GATE, DECODE_WAIT, weight)
    }

    #[cfg(test)]
    fn acquire_wait(wait: Duration) -> Option<Self> {
        Self::acquire_from(&DECODE_GATE, wait, 1)
    }

    fn acquire_from(gate: &'static DecodeGate, wait: Duration, weight: usize) -> Option<Self> {
        let weight = weight.clamp(1, MAX_CONCURRENT_DECODES);
        let deadline = Instant::now().checked_add(wait)?;
        let mut slots = gate.slots.lock().unwrap_or_else(|e| e.into_inner());
        if slots.active_weight + weight <= MAX_CONCURRENT_DECODES && slots.waiting == 0 {
            slots.active_weight += weight;
            return Some(Self { gate, weight });
        }
        if slots.waiting >= MAX_DECODE_WAITERS || slots.finished.len() >= 64 {
            // A long finished list means the head ticket is
            // stuck; queueing more waiters only grows it via
            // timeout churn. Fail honestly instead.
            return None;
        }
        // Reserve finished-set capacity for every queued
        // waiter plus this one *before* mutating ticket
        // state, so `finish` pushes never reallocate (and a
        // reserve panic leaves the gate consistent).
        let reserve = slots.waiting + 1;
        slots.finished.reserve(reserve);
        slots.queued_weights.reserve(reserve);
        let ticket = slots.next_ticket;
        slots.next_ticket = slots.next_ticket.wrapping_add(1);
        slots.waiting += 1;
        slots.queued_weights.push((ticket, weight, Instant::now()));
        loop {
            // Slot check before the deadline check: a slot freed
            // at the deadline instant is taken, not refused.
            // The first `free_slots` tickets are eligible (no
            // barging past them, no idle second slot).
            let free_slots = MAX_CONCURRENT_DECODES.saturating_sub(slots.active_weight);
            // Live tickets ahead of this one: ticket distance
            // minus finished tickets in between (a timed-out
            // ticket must not keep reserving a slot).
            let distance = ticket.wrapping_sub(slots.head_ticket);
            let finished_ahead = slots
                .finished
                .iter()
                .filter(|t| t.wrapping_sub(slots.head_ticket) < distance)
                .count() as u64;
            // Rank among live tickets; each ticket ahead is
            // reserved one slot, so a heavy (weight-2) ticket
            // behind a live ticket cannot take both slots,
            // and non-head bypass stops once enough tickets
            // have finished out of order.
            let rank = distance - finished_ahead;
            // A heavy head that cannot fit the free slots
            // must not idle them: queued lights that do fit
            // may bypass, bounded per head (see
            // MAX_HEAVY_HEAD_BYPASS).
            let (head_weight, head_waited) = slots
                .queued_weights
                .iter()
                .find(|(t, _, _)| *t == slots.head_ticket)
                .map_or((1, Duration::ZERO), |(_, w, at)| (*w, at.elapsed()));
            // Time-aware bypass: count alone let four slow
            // light decodes consume the heavy head's whole
            // wait deadline, and each new heavy head granted
            // a fresh set, starving heavies indefinitely
            // under a steady light stream. Bypass only while
            // the head is young; after half its deadline the
            // slots drain toward it.
            let heavy_head_bypass = rank > 0
                && head_weight > free_slots
                && weight <= free_slots
                && slots.head_bypasses < MAX_HEAVY_HEAD_BYPASS
                && head_waited < DECODE_WAIT / 2;
            if (rank < free_slots as u64
                && weight as u64 <= free_slots as u64 - rank
                && (rank == 0 || slots.finished.len() < MAX_GATE_BYPASS))
                || heavy_head_bypass
            {
                if heavy_head_bypass && rank >= free_slots as u64 {
                    slots.head_bypasses += 1;
                }
                slots.active_weight += weight;
                slots.waiting -= 1;
                slots.queued_weights.retain(|(t, _, _)| *t != ticket);
                slots.finish(ticket);
                // Wake the new head if a slot remains; notify_all
                // because notify_one could wake a non-head waiter
                // and strand the head asleep.
                gate.cvar.notify_all();
                return Some(Self { gate, weight });
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                slots.waiting -= 1;
                slots.queued_weights.retain(|(t, _, _)| *t != ticket);
                slots.finish(ticket);
                // A non-head timeout can make a later ticket
                // eligible (its rank drops); wake everyone,
                // not only when the head timed out, or the
                // newly-eligible waiter sleeps to its deadline
                // beside an idle slot.
                gate.cvar.notify_all();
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
        slots.active_weight = slots.active_weight.saturating_sub(self.weight);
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

/// `None` when over budget; otherwise the estimated peak
/// decoder bytes, for the weighted decode gate.
fn jpeg_peak(data: &[u8]) -> Option<u64> {
    let mut peak: u64 = 0;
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
            return None;
        }
        if data.get(pos) != Some(&0xFF) {
            return Some(peak);
        }
        let mut i = pos + 1;
        while data.get(i) == Some(&0xFF) {
            i += 1;
        }
        let Some(&marker) = data.get(i) else {
            return Some(peak);
        };
        pos = i + 1;
        match marker {
            0x00 | 0x01 | 0xD0..=0xD9 => return Some(peak),
            0xC0..=0xC2 => {
                // length(2) precision(1) height(2) width(2)
                // ncomp(1) then 3 bytes per component.
                let Some(len) = data
                    .get(pos..pos + 2)
                    .and_then(|b| b.try_into().ok())
                    .map(|b: [u8; 2]| usize::from(u16::from_be_bytes(b)))
                else {
                    return Some(peak);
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
                    return Some(peak);
                };
                if len < 8 + 3 * usize::from(ncomp) || !(1..=4).contains(&ncomp) {
                    return Some(peak);
                }
                let mut sampling = [(0u64, 0u64); 4];
                let (mut hmax, mut vmax) = (1u64, 1u64);
                for c in 0..usize::from(ncomp) {
                    let Some(&hv) = data.get(pos + 9 + 3 * c) else {
                        return Some(peak);
                    };
                    let (ch, cv) = (u64::from(hv >> 4), u64::from(hv & 0x0F));
                    if !(1..=4).contains(&ch) || !(1..=4).contains(&cv) {
                        return Some(peak);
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
                let sof_peak = total_blocks
                    .checked_mul(256)
                    .and_then(|n| n.checked_add(planes))
                    .and_then(|n| n.checked_add(w * h * 4));
                match sof_peak {
                    Some(n) if n <= MAX_PEAK_BYTES => peak = peak.max(n),
                    _ => return None,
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
                    return Some(peak);
                };
                if len < 2 {
                    return Some(peak);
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
                        let ss = data.get(pos + 3 + 2 * usize::from(ns)).copied();
                        let se = data.get(pos + 3 + 2 * usize::from(ns) + 1).copied();
                        if let Some(&ahal) = data.get(pos + 3 + 2 * usize::from(ns) + 2) {
                            if ahal >> 4 > 0 {
                                // Refinement walks every
                                // coefficient in the band per
                                // block (EOB-run path included),
                                // so charge by band width, not a
                                // flat 4x: a 1-63 band at 13
                                // refinement steps was ~16x
                                // undercharged.
                                let band = match (ss, se) {
                                    (Some(ss), Some(se)) if se >= ss => u64::from(se - ss) + 1,
                                    _ => 63,
                                };
                                charge = charge.saturating_mul(band.div_ceil(4).max(4));
                            }
                        }
                    }
                }
                scan_work = scan_work.saturating_add(charge);
                if scan_work > MAX_JPEG_SCAN_BLOCKS {
                    return None;
                }
                pos += len;
                // Skip entropy: FF00 is a stuffed data byte,
                // FFD0-D7 restart markers, FFFF fill; any
                // other FFxx ends the scan.
                loop {
                    match data.get(pos) {
                        None => return Some(peak),
                        Some(0xFF) => match data.get(pos + 1) {
                            Some(0x00) | Some(0xD0..=0xD7) => pos += 2,
                            Some(0xFF) => pos += 1,
                            Some(_) => break,
                            None => return Some(peak),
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
                    return Some(peak);
                };
                if len < 2 {
                    return Some(peak);
                }
                pos += len;
            }
        }
    }
}

/// Skip a GIF sub-block chain starting at `pos`. Returns
/// the next position (`None` when truncated -- the decoder
/// refuses those too, but only after copying the partial
/// payload, so the payload count is returned either way
/// and must be charged) and the payload bytes seen.
fn gif_skip_sub_blocks(data: &[u8], mut pos: usize) -> (Option<usize>, u64, u64) {
    let mut payload: u64 = 0;
    let mut sub_blocks: u64 = 0;
    loop {
        let Some(&len_byte) = data.get(pos) else {
            return (None, payload, sub_blocks);
        };
        let len = usize::from(len_byte);
        pos += 1;
        if len == 0 {
            return (Some(pos), payload, sub_blocks);
        }
        payload += len as u64;
        sub_blocks += 1;
        match pos.checked_add(len) {
            Some(next) if next <= data.len() => pos = next,
            _ => return (None, payload, sub_blocks),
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
fn gif_peak(data: &[u8], canvas_pixels: u64) -> Option<u64> {
    if canvas_pixels == 0 {
        return Some(0);
    }
    let max_frames = MAX_COMPOSITED_PIXELS / canvas_pixels;
    let Some(&packed) = data.get(10) else {
        return Some(0);
    };
    let mut pos = 13usize;
    if packed & 0x80 != 0 {
        pos += 3usize << ((packed & 0x07) + 1);
    }
    let mut frames: u64 = 0;
    // Disposal-3 is per-frame state, not a latch: the saved
    // canvas exists only for a frame whose graphic-control
    // extension declares disposal 3 (and is consumed before
    // the next frame). Latching it charged a phantom saved
    // canvas to every later frame and to a trailing GCE
    // with no frame at all, false-refusing valid files at
    // the peak boundary.
    let mut pending_disposal3 = false;
    let mut prev_saved = false;
    let mut max_rect_pixels: u64 = 0;
    let mut max_payload_bytes: u64 = 0;
    // The decoder allocates (and zeroes) the full canvas
    // before the block loop, so even a trailer/EOF/unknown
    // introducer with no frames peaks at one canvas raster;
    // charging 0 there classified a 244 MiB zeroing as a
    // light decode.
    let mut peak: u64 = canvas_pixels.saturating_mul(4);
    let mut blocks: u64 = 0;
    // Aggregate LZW dictionary-reset work across frames:
    // every reset (initial per frame plus each clear code)
    // heap-allocates one Vec per literal in the decoder, so
    // per-frame clear budgets alone let 10,000 small frames
    // at min_code_size 8 mint ~20M allocations inside the
    // composited-pixel cap.
    let mut reset_work: u64 = 0;
    // Aggregate copied-extension sub-blocks and LZW codes:
    // the decoder heap-allocates one Vec per copied
    // sub-block (app/plain-text) and clones a Vec per LZW
    // code, so per-extension/per-frame caps alone let a
    // 32 MiB stream mint tens of millions of allocations
    // while classifying light.
    let mut copied_sub_blocks: u64 = 0;
    let mut total_codes: u64 = 0;
    // Peak bytes for a moment holding `rasters` canvas-sized
    // buffers plus the LZW index plane and a payload copy.
    // The decoder's compressed-payload copy stays live
    // through decode/composite/clone, so the largest frame
    // payload is charged too.
    let peak_bytes = |rasters: u64, rect: u64, payload: u64| -> Option<u64> {
        // LZW dictionary entries (sum of entry lengths plus
        // Vec capacity slack) live beside the index plane;
        // a fixed allowance covers the bounded table.
        // Entry lengths sum to ~8.4 MiB and clone+push
        // growth leaves capacities near 2x length.
        let dict = if rect > 0 { 20 * 1024 * 1024 } else { 0 };
        canvas_pixels
            .checked_mul(rasters)
            .and_then(|px| px.checked_mul(4))
            .and_then(|bytes| bytes.checked_add(rect))
            .and_then(|bytes| bytes.checked_add(dict))
            .and_then(|bytes| bytes.checked_add(payload))
    };
    loop {
        blocks += 1;
        if blocks > 200_000 {
            // Millions of tiny extensions are allocation churn
            // in the decoder; legitimate files carry a handful
            // of blocks per frame and frames are capped.
            return None;
        }
        match data.get(pos) {
            Some(0x3B) | None => return Some(peak),
            Some(0x21) => {
                // Graphic control extension: label 0xF9, one
                // 4-byte block whose packed byte carries the
                // disposal method in bits 2-4. Only the exact
                // shape the decoder accepts sets pending
                // disposal; anything else is refused by the
                // decoder. A later GCE overwrites an earlier
                // one in this walk (the decoder refuses
                // duplicates, so no frame is ever composited
                // under the overwritten value).
                if data.get(pos + 1) == Some(&0xF9) && data.get(pos + 2) == Some(&4) {
                    if let Some(p) = data.get(pos + 3) {
                        pending_disposal3 = (p >> 2) & 0x07 == 3;
                    }
                }
                // Extension: label byte, then sub-blocks. The
                // decoder copies application/plain-text
                // extension payloads into per-sub-block Vecs
                // beside the canvas and retained clones, so
                // the largest extension payload (plus Vec
                // overhead) charges to peak like a frame
                // payload; a 26 MiB comment/application block
                // beside an at-cap canvas otherwise passed.
                let (next, payload, sub_blocks) = gif_skip_sub_blocks(data, pos + 2);
                // Label-aware: comments (0xFE) are skipped
                // without copying and graphic control (0xF9)
                // is a fixed 4-byte block, so charging their
                // payload false-refused valid files at the
                // peak boundary. Application (0xFF) and
                // plain-text (0x01) payloads are copied into
                // per-sub-block Vecs: charge payload plus
                // Vec overhead, and cap the aggregate copied
                // sub-block count (allocation churn).
                let label = data.get(pos + 1).copied().unwrap_or(0);
                let ext_charge = if matches!(label, 0xFF | 0x01) {
                    copied_sub_blocks = copied_sub_blocks.saturating_add(sub_blocks);
                    if copied_sub_blocks > 65_536 {
                        return None;
                    }
                    payload + payload / 8 + sub_blocks.saturating_mul(24)
                } else {
                    0
                };
                let rasters = frames + 1 + u64::from(prev_saved);
                match peak_bytes(rasters, 0, ext_charge) {
                    Some(n) if n <= MAX_PEAK_BYTES => peak = peak.max(n),
                    _ => return None,
                }
                let Some(next) = next else {
                    return Some(peak);
                };
                pos = next;
            }
            Some(0x2C) => {
                frames += 1;
                if frames > max_frames {
                    return None;
                }
                // Frame rect (left/top/width/height after the
                // introducer) sizes the LZW index plane. A
                // rect escaping the canvas is refused by the
                // decoder before LZW, so charge/budget only
                // the canvas-bounded area.
                let mut rect_pixels: u64 = 0;
                if let (Some(fw), Some(fh)) = (le_u16(data, pos + 5), le_u16(data, pos + 7)) {
                    rect_pixels = (u64::from(fw) * u64::from(fh)).min(canvas_pixels);
                    max_rect_pixels = max_rect_pixels.max(rect_pixels);
                }
                // Clone moment: retained clones + canvas +
                // new clone, plus the saved canvas only when
                // this frame declares disposal 3.
                let rasters = frames + 1 + u64::from(pending_disposal3);
                match peak_bytes(rasters, max_rect_pixels, max_payload_bytes) {
                    Some(n) if n <= MAX_PEAK_BYTES => peak = peak.max(n),
                    _ => return None,
                }
                // Descriptor (9 bytes after introducer), optional
                // local table, LZW minimum code size, sub-blocks.
                let Some(&ipacked) = data.get(pos + 9) else {
                    return Some(peak);
                };
                let mut next = pos + 10;
                if ipacked & 0x80 != 0 {
                    next += 3usize << ((ipacked & 0x07) + 1);
                }
                let Some(&min_code_size) = data.get(next) else {
                    return Some(peak);
                };
                // Walk the sub-blocks feeding the LZW work
                // budget and counting payload bytes.
                let mut budget = GifLzwBudget::new(min_code_size, rect_pixels);
                let mut payload_bytes: u64 = 0;
                let mut p = next + 1;
                let mut truncated = false;
                loop {
                    let Some(&len) = data.get(p) else {
                        truncated = true;
                        break;
                    };
                    p += 1;
                    if len == 0 {
                        break;
                    }
                    payload_bytes += u64::from(len);
                    let Some(chunk) = data.get(p..p + usize::from(len)) else {
                        truncated = true;
                        break;
                    };
                    if let Some(b) = budget.as_mut() {
                        for &byte in chunk {
                            if b.feed(byte) {
                                return None;
                            }
                        }
                    }
                    p += usize::from(len);
                }
                if let Some(b) = &budget {
                    total_codes = total_codes.saturating_add(b.codes);
                    if total_codes > 16_000_000 {
                        return None;
                    }
                    reset_work = reset_work
                        .saturating_add((b.clears + 1).saturating_mul(1u64 << min_code_size));
                    if reset_work > 8_000_000 {
                        return None;
                    }
                }
                // The decoder copies the sub-block chain into
                // a growing Vec before discovering truncation,
                // so partial payloads charge too, with the
                // growth transient (old + new capacity).
                max_payload_bytes = max_payload_bytes.max(payload_bytes.saturating_mul(2));
                if truncated {
                    return match peak_bytes(rasters, max_rect_pixels, max_payload_bytes) {
                        Some(n) if n <= MAX_PEAK_BYTES => Some(peak.max(n)),
                        _ => None,
                    };
                }
                match peak_bytes(rasters, max_rect_pixels, max_payload_bytes) {
                    Some(n) if n <= MAX_PEAK_BYTES => peak = peak.max(n),
                    _ => return None,
                }
                prev_saved = pending_disposal3;
                pending_disposal3 = false;
                pos = p;
            }
            Some(_) => return Some(peak),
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
/// peak instead. Repeats hidden behind such a transform
/// cannot be located by parsing, but a subtract-green
/// flood is a period-3 bit pattern (`101` per entry), so
/// the remaining stream is scanned for a long run of that
/// pattern's byte cycle: seven pattern bytes cannot occur
/// in legitimate entropy data, and capping the run caps
/// hidden repeats at a handful of raster walks. Repeated
/// predictor/cross-color/color-index transforms are
/// bit-periodic (zero-bit subimages), so the remaining
/// stream is also scanned for a long non-constant periodic
/// run at any period 12..=160 bits; the decoder-side
/// duplicate-transform cap remains the real fix. When the
/// prefix parses to completion, the cache/meta header bits
/// are parsed exactly and only a present meta subimage is
/// charged. Truncated prefixes defer to the decoder with
/// no charge.
struct Vp8lPrefix {
    subtract_repeat: bool,
    /// Subimage allowances to charge, in units of a tile-4
    /// subimage (ceil(w/4)*ceil(h/4) px): predictor/cross
    /// charge 2 (their subimage + possible meta behind it),
    /// color-index charges 1 (possible meta), a parsed meta
    /// header charges its exact tile instead.
    charge_units: u64,
    meta_tile: Option<u64>,
    /// Color-cache bits when the prefix parsed far enough
    /// to read them exactly (meta header reached); `None`
    /// when a transform subimage hides them, in which
    /// case the meta-group charge assumes the maximum.
    cache_bits: Option<u32>,
}

/// Long run of the subtract-green entry pattern in
/// `stream[from..]`: each entry is bits `1,0,1`, so a flood
/// is the byte cycle 6D DB B6 (any rotation) repeated.
fn subtract_green_run(stream: &[u8], from: usize) -> bool {
    const CYCLE: [u8; 3] = [0x6D, 0xDB, 0xB6];
    let mut run = 0usize;
    let mut expected = 0u8;
    for &byte in stream.get(from..).unwrap_or(&[]) {
        if run > 0 && byte == expected {
            run += 1;
        } else if let Some(i) = CYCLE.iter().position(|b| *b == byte) {
            run = 1;
            expected = CYCLE[(i + 1) % 3];
            continue;
        } else {
            run = 0;
            continue;
        }
        if run >= 7 {
            return true;
        }
        let i = CYCLE.iter().position(|b| *b == byte).unwrap_or(0);
        expected = CYCLE[(i + 1) % 3];
    }
    false
}

/// Long non-constant periodic run in the first 64 KiB of
/// `stream[from..]`, at any bit period 12..=160. Repeated
/// predictor/cross-color/color-index transforms (each with
/// a zero-bit-per-pixel subimage, ~27 bits total) and
/// interleaved subtract-green floods are exactly periodic
/// bit patterns the decoder retains/walks per repeat --
/// 200k predictor repeats retain ~781 MiB on a 4000x4000
/// canvas while charging as light. Legitimate entropy data
/// is not bit-periodic over 1024+ bits; constant runs
/// (flat-image zero-bit entropy) are exempt, since a zero
/// bit there ends the transform list instead of repeating
/// it. Word-parallel: ~150 periods x 8K words.
fn periodic_transform_flood(stream: &[u8], from: usize) -> bool {
    let data = stream.get(from..).unwrap_or(&[]);
    let data = &data[..data.len().min(16 * 1024)];
    if data.len() < 256 {
        return false;
    }
    // Little-endian bit words: bit i is (words[i/64] >> i%64).
    let mut words = vec![0u64; data.len().div_ceil(8)];
    for (i, chunk) in data.chunks(8).enumerate() {
        let mut buf = [0u8; 8];
        buf[..chunk.len()].copy_from_slice(chunk);
        words[i] = u64::from_le_bytes(buf);
    }
    for period in 12..=160usize {
        let word_shift = period / 64;
        let bit_shift = (period % 64) as u32;
        // Current suffix run of matched bits, and whether
        // the original bits *inside that run* contain a
        // one / a zero. Only run bits may be counted: a
        // boundary word holding e.g. 0xFF before a long
        // zero run must not make the constant zero run
        // look non-constant (0xFF + 4095 zero bytes is
        // flat entropy, not a transform flood).
        let mut run = 0usize;
        let mut run_has_one = false;
        let mut run_has_zero = false;
        for i in word_shift..words.len() {
            let shifted = if bit_shift == 0 {
                words[i - word_shift]
            } else if i - word_shift == 0 {
                words[0] << bit_shift
            } else {
                (words[i - word_shift] << bit_shift)
                    | (words[i - word_shift - 1] >> (64 - bit_shift))
            };
            // Bit j of `matched` compares original bits
            // i*64+j and i*64+j-period. The first `period`
            // bits overall have no predecessor; mask them
            // in the first compared word.
            let mut matched = !(words[i] ^ shifted);
            if i == word_shift && bit_shift != 0 {
                matched &= u64::MAX << bit_shift;
            }
            if matched == u64::MAX {
                run += 64;
                run_has_one |= words[i] != 0;
                run_has_zero |= words[i] != u64::MAX;
                if run >= 1024 && run_has_one && run_has_zero {
                    return true;
                }
                continue;
            }
            // Partial word: the run may span the previous
            // suffix plus the leading matched bits here.
            // Only those leading bits of this word join
            // the run, so mask before judging constancy.
            let leading = matched.trailing_ones() as usize;
            if leading > 0 && run + leading >= 1024 {
                let mask = if leading >= 64 {
                    u64::MAX
                } else {
                    (1u64 << leading) - 1
                };
                let bits = words[i] & mask;
                if (run_has_one || bits != 0) && (run_has_zero || bits != mask) {
                    return true;
                }
            }
            // New suffix run: the trailing matched bits,
            // judged on those bits alone.
            let trailing = matched.leading_ones() as usize;
            run = trailing;
            if trailing > 0 {
                let mask = u64::MAX << (64 - trailing);
                let bits = words[i] & mask;
                run_has_one = bits != 0;
                run_has_zero = bits != mask;
            } else {
                run_has_one = false;
                run_has_zero = false;
            }
        }
    }
    false
}

/// Aggregate bytes `periodic_transform_flood` may scan
/// across every VP8L/ALPH chunk in one file. The scan is
/// ~19 word-ops per scanned byte (149 periods), and its
/// 16 KiB window resets per chunk, so a 32 MiB RIFF of
/// ~2,000 minimum transform-bearing VP8L chunks forced
/// ~625M iterations in the sniff phase while every
/// memory charge stayed under the ceiling. Exhaustion
/// refuses (subtract_repeat) rather than skipping the
/// scan, which would reopen the flood bypass.
const MAX_PERIODIC_SCAN_BYTES: u64 = 2 * 1024 * 1024;

fn vp8l_prefix(stream: &[u8], headerless: bool, scan_budget: &std::cell::Cell<u64>) -> Vp8lPrefix {
    let none = Vp8lPrefix {
        subtract_repeat: false,
        charge_units: 0,
        meta_tile: None,
        cache_bits: None,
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
                Some(kind) => {
                    // Unparseable subimage follows; scan the
                    // rest of the stream for a hidden
                    // subtract-green flood behind it. Charge
                    // the periodic scan's window against the
                    // per-file aggregate budget first.
                    let scanned = (stream.len() - bit_pos / 8).min(16 * 1024) as u64;
                    let total = scan_budget.get().saturating_add(scanned);
                    scan_budget.set(total);
                    if total > MAX_PERIODIC_SCAN_BYTES
                        || subtract_green_run(stream, bit_pos / 8)
                        || periodic_transform_flood(stream, bit_pos / 8)
                    {
                        return Vp8lPrefix {
                            subtract_repeat: true,
                            ..none
                        };
                    }
                    return Vp8lPrefix {
                        charge_units: if kind == 3 { 1 } else { 2 },
                        ..none
                    };
                }
                None => return none,
            },
        }
    }
    // Cache-bits header, then meta-prefix presence. The
    // cache size widens the green alphabet of every meta
    // Huffman group, so keep its exact value for the
    // group charge below.
    let cache_bits = match read(1) {
        Some(1) => match read(4) {
            Some(bits) => bits,
            None => return none,
        },
        Some(_) => 0,
        None => return none,
    };
    match read(1) {
        Some(1) => match read(3) {
            Some(bits) => Vp8lPrefix {
                meta_tile: Some(1u64 << (bits + 2)),
                cache_bits: Some(cache_bits),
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
/// Over-budget is an explicit flag: signalling it through
/// an impossible charge overflowed the peak arithmetic
/// into `None`, which callers read as "defer to decoder",
/// silently bypassing the refusal.
#[derive(Clone, Copy)]
struct AlphInfo {
    header: u8,
    charge_units: u64,
    meta_tile: Option<u64>,
    cache_bits: Option<u32>,
    over_budget: bool,
}

fn alph_info(payload: &[u8], scan_budget: &std::cell::Cell<u64>) -> Option<AlphInfo> {
    let header = *payload.first()?;
    if header & 0x03 == 1 {
        let prefix = vp8l_prefix(&payload[1..], true, scan_budget);
        Some(AlphInfo {
            header,
            charge_units: prefix.charge_units,
            meta_tile: prefix.meta_tile,
            cache_bits: prefix.cache_bits,
            over_budget: prefix.subtract_repeat,
        })
    } else {
        Some(AlphInfo {
            header,
            charge_units: 0,
            meta_tile: None,
            cache_bits: None,
            over_budget: false,
        })
    }
}

/// Worst-case retained bytes for VP8L meta-prefix Huffman
/// groups. The meta image's largest code selects the
/// group count, so one meta pixel can demand all 65,536
/// groups; the decoder retains every group (5 Huffman
/// tables each) for the whole entropy decode. Per group
/// the symbol vectors hold the full alphabets -- green
/// 280 + color-cache (up to 2^11), red/blue/alpha 256
/// each, distance 40, at 2 bytes per symbol: 392 MiB of
/// symbols alone at cache_bits 11 (136 MiB with no
/// cache), beside ~20 MiB of group structs (5 x 64 B),
/// the Vec growth transient (half the final struct
/// array), and per-allocation overhead for 5 allocations
/// per group. A flat 32 MiB allowance classified that
/// peak as light; charge the true worst case instead,
/// so such streams decode exclusively (heavy) or refuse
/// against the peak ceiling. `cache_bits` is exact when
/// the prefix parse reached the meta header; behind a
/// transform it is unknown and the maximum is assumed.
fn meta_huffman_group_charge(cache_bits: Option<u32>) -> u64 {
    const GROUPS: u64 = 65_536;
    let cache_size = match cache_bits {
        Some(0) => 0,
        Some(bits) => 1u64 << bits.min(11),
        None => 1u64 << 11,
    };
    let symbols_per_group = (280 + cache_size + 256 * 3 + 40) * 2;
    let structs = GROUPS * 5 * 64;
    GROUPS * symbols_per_group + structs + structs / 2 + GROUPS * 5 * 32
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
/// charges only its byte plane. The alpha plane covers the
/// inner image (the decoder decodes it at inner dimensions,
/// not the ANMF frame rect), and its subimage allowance
/// uses the same exact ceil(w/tile)*ceil(h/tile) geometry
/// as the still path -- area-only arithmetic undercharged
/// narrow images by up to 4x. VP8 lossy additionally holds
/// macroblock-rounded Y/U/V reconstruction planes and the
/// macroblock table beside the raster.
fn webp_image_peak_bytes(
    kind: &[u8],
    payload: &[u8],
    alph: Option<AlphInfo>,
    scan_budget: &std::cell::Cell<u64>,
) -> Option<(u64, u64)> {
    let (w, h) = webp_inner_dimensions(kind, payload)?;
    let pixels = w.checked_mul(h)?;
    let raster = pixels.checked_mul(4)?;
    let rasters: u64 = if kind == b"VP8L" { 2 } else { 1 };
    let mut peak = pixels.checked_mul(4 * rasters)?;
    if kind == b"VP8 " {
        let mb_cols = w.div_ceil(16);
        let mb_rows = h.div_ceil(16);
        let planes = (mb_cols * 16)
            .checked_mul(mb_rows * 16)
            .and_then(|y| y.checked_add(2 * (mb_cols * 8) * (mb_rows * 8)))
            .and_then(|n| n.checked_add(mb_cols * mb_rows * 32))?;
        peak = peak.checked_add(planes)?;
    }
    let subimage = |tile: u64| {
        w.div_ceil(tile)
            .checked_mul(h.div_ceil(tile))
            .and_then(|px| px.checked_mul(4))
    };
    if kind == b"VP8L" {
        let prefix = vp8l_prefix(payload, false, scan_budget);
        if prefix.subtract_repeat {
            return Some((u64::MAX, raster));
        }
        let extra = match prefix.meta_tile {
            Some(tile) => subimage(tile)?,
            None => subimage(4)?.checked_mul(prefix.charge_units)?,
        };
        peak = peak.checked_add(extra)?;
        // Meta-prefix Huffman groups whenever a meta
        // subimage is present or may hide behind a
        // transform: charge the true retained worst case
        // (see meta_huffman_group_charge), not a flat
        // allowance the real peak dwarfs.
        if prefix.meta_tile.is_some() || prefix.charge_units > 0 {
            peak = peak.checked_add(meta_huffman_group_charge(prefix.cache_bits))?;
        }
    }
    if let Some(alph) = alph {
        if alph.over_budget {
            return Some((u64::MAX, raster));
        }
        peak = peak.checked_add(match alph.header & 0x03 {
            // Compressed: VP8L raster + predictor twin +
            // exact subimage allowances.
            1 => {
                let extra = match alph.meta_tile {
                    Some(tile) => subimage(tile)?,
                    None => subimage(4)?.checked_mul(alph.charge_units)?,
                };
                let groups = if alph.meta_tile.is_some() || alph.charge_units > 0 {
                    meta_huffman_group_charge(alph.cache_bits)
                } else {
                    0
                };
                pixels
                    .checked_mul(8)?
                    .checked_add(extra)?
                    .checked_add(groups)?
            }
            // Raw plane.
            0 => pixels,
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
fn webp_peak(data: &[u8], canvas: Option<(u64, u64)>) -> Option<u64> {
    let mut frames: u64 = 0;
    let mut max_frame_peak: u64 = 0;
    let mut max_frame_raster: u64 = 0;
    let mut still_alph: Option<AlphInfo> = None;
    let mut still_peak: u64 = 0;
    let mut composite_peak: u64 = 0;
    let mut animated = false;
    let chunk_count = std::cell::Cell::new(0u64);
    let scan_budget = std::cell::Cell::new(0u64);
    let over = webp_walk_chunks(data, 12, data.len(), &chunk_count, &mut |kind, payload| {
        match kind {
            b"VP8X" => {
                if payload.first().is_some_and(|f| f & 0x02 != 0) {
                    animated = true;
                }
                false
            }
            b"ALPH" => {
                // Still-image alpha; only its header byte is
                // charged, but the chunk may precede or follow
                // the image chunk, so keep the header.
                // First ALPH wins: the decoder refuses a
                // duplicate before decoding alpha, and a
                // later benign chunk must not erase an
                // earlier over-budget one from the charge.
                if still_alph.is_none() {
                    still_alph = alph_info(payload, &scan_budget);
                }
                false
            }
            b"VP8 " | b"VP8L" => {
                if webp_inner_dimensions(kind, payload).is_some_and(|(w, h)| dims_over_cap(w, h)) {
                    return true;
                }
                if let Some((peak, _)) =
                    webp_image_peak_bytes(kind, payload, still_alph, &scan_budget)
                {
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
                // ALPH, then VP8/VP8L). A short ANMF still
                // allocated the canvas in the decoder before
                // refusing, so it falls through to the
                // composite charge with no frame peak.
                let mut frame_alph: Option<AlphInfo> = None;
                let mut frame_peak: u64 = 0;
                let mut frame_raster: u64 = 0;
                let inner_over = payload.len() >= 16
                    && webp_walk_chunks(payload, 16, payload.len(), &chunk_count, &mut |k, p| {
                        match k {
                            b"ALPH" => {
                                if frame_alph.is_none() {
                                    frame_alph = alph_info(p, &scan_budget);
                                }
                                false
                            }
                            b"VP8 " | b"VP8L" => {
                                if webp_inner_dimensions(k, p)
                                    .is_some_and(|(w, h)| dims_over_cap(w, h))
                                {
                                    return true;
                                }
                                if let Some((peak, raster)) =
                                    webp_image_peak_bytes(k, p, frame_alph, &scan_budget)
                                {
                                    frame_peak = frame_peak.max(peak);
                                    frame_raster = frame_raster.max(raster);
                                }
                                false
                            }
                            _ => false,
                        }
                    });
                if inner_over {
                    return true;
                }
                // Frame peak alone must respect the ceiling
                // even without a VP8X canvas to composite
                // against (defense in depth; the decoder
                // requires VP8X/ANIM for ANMF).
                if frame_peak > MAX_PEAK_BYTES {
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
                    match peak {
                        Some(n) if n <= MAX_PEAK_BYTES => composite_peak = composite_peak.max(n),
                        _ => return true,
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
    if over {
        return None;
    }
    // The decoder allocates the animated canvas before
    // checking that any frame exists, so an animated VP8X
    // with no (or only short) ANMF still peaks at one
    // canvas raster.
    if animated {
        if let Some((w, h)) = canvas {
            let canvas_bytes = w.checked_mul(h).and_then(|n| n.checked_mul(4))?;
            composite_peak = composite_peak.max(canvas_bytes);
        }
    }
    // The decoder's chunk Vec is live beside the raster.
    Some(
        still_peak
            .max(composite_peak)
            .max(max_frame_peak)
            .saturating_add(chunk_count.get() * 32),
    )
}

/// DEFLATE stored-block copy-work budget. The decoder's
/// stored-block path copies the entire remaining IDAT
/// stream for every stored block, so empty/small stored
/// blocks are quadratic: ~6M empty blocks in a 32 MiB IDAT
/// (which passes the IDAT/inflated ratio cap when the
/// declared geometry is large) would copy ~100 GiB. Walk
/// the block structure charging each stored block the
/// remaining stream length, refusing past this copy-work
/// ceiling. Compressed blocks are symbol-walked (no output
/// materialized) to reach later blocks; the walk defers
/// to the decoder on any malformation, and stops after a
/// bounded symbol count (a flood hidden behind a larger
/// compressed prefix is a documented residual -- the
/// decoder must decode that prefix first regardless).
const MAX_STORED_COPY_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_DEFLATE_WALK_SYMBOLS: u64 = 32_000_000;
/// Symbol-equivalent charge per compressed block: both the
/// walker and the decoder rebuild 288+30-entry Huffman
/// tables (with allocations) per block, so millions of
/// empty 10-bit fixed blocks are table-rebuild churn the
/// symbol count alone never sees. Legitimate encoders emit
/// at most a few hundred blocks in a 32 MiB stream.
const DEFLATE_BLOCK_CHARGE: u64 = 4096;

struct DeflateWalk<'a> {
    segments: &'a [&'a [u8]],
    seg: usize,
    pos: usize,
    bit_buf: u32,
    bit_len: u32,
    /// Bytes consumed from segments (including bit_buf).
    consumed: u64,
    total: u64,
}

impl DeflateWalk<'_> {
    fn bits(&mut self, count: u32) -> Option<u32> {
        while self.bit_len < count {
            let byte = loop {
                let segment = self.segments.get(self.seg)?;
                if self.pos < segment.len() {
                    let b = segment[self.pos];
                    self.pos += 1;
                    self.consumed += 1;
                    break b;
                }
                self.seg += 1;
                self.pos = 0;
            };
            self.bit_buf |= u32::from(byte) << self.bit_len;
            self.bit_len += 8;
        }
        let value = self.bit_buf & ((1u32 << count) - 1);
        self.bit_buf >>= count;
        self.bit_len -= count;
        Some(value)
    }

    fn align_byte(&mut self) {
        let drop = self.bit_len % 8;
        self.bit_buf >>= drop;
        self.bit_len -= drop;
    }

    fn skip_bytes(&mut self, mut count: u64) -> Option<()> {
        // Whole bytes buffered in bit_buf come first.
        let buffered = u64::from(self.bit_len / 8);
        let take = buffered.min(count);
        self.bit_buf >>= take * 8;
        self.bit_len -= (take * 8) as u32;
        count -= take;
        while count > 0 {
            let segment = self.segments.get(self.seg)?;
            let available = (segment.len() - self.pos) as u64;
            if available == 0 {
                self.seg += 1;
                self.pos = 0;
                continue;
            }
            let take = available.min(count);
            self.pos += take as usize;
            self.consumed += take;
            count -= take;
        }
        Some(())
    }

    fn remaining(&self) -> u64 {
        self.total
            .saturating_sub(self.consumed)
            .saturating_add(u64::from(self.bit_len / 8))
    }
}

/// Canonical Huffman table for the block walk.
struct WalkHuffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl WalkHuffman {
    fn new(lengths: &[u8]) -> Option<Self> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return None;
            }
            counts[usize::from(len)] += 1;
        }
        if counts[0] as usize == lengths.len() {
            // All-zero table: the decoder explicitly allows
            // it (all-literal data, unused distance table).
            // Deferring here let a stored-block flood hide
            // behind such a block, uncharged. Mirror the
            // decoder: an empty table that decodes nothing
            // (any use defers via `decode` returning None).
            return Some(Self {
                counts,
                symbols: Vec::new(),
            });
        }
        // Oversubscribed tables defer to the decoder.
        let mut left: i32 = 1;
        for len in 1..16 {
            left <<= 1;
            left -= i32::from(counts[len]);
            if left < 0 {
                return None;
            }
        }
        let mut offsets = [0u16; 16];
        for len in 1..15 {
            offsets[len + 1] = offsets[len] + counts[len];
        }
        let mut symbols = vec![0u16; lengths.len() - counts[0] as usize];
        for (symbol, &len) in lengths.iter().enumerate() {
            if len != 0 {
                symbols[usize::from(offsets[usize::from(len)])] = symbol as u16;
                offsets[usize::from(len)] += 1;
            }
        }
        Some(Self { counts, symbols })
    }

    fn decode(&self, walk: &mut DeflateWalk) -> Option<u16> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..16 {
            code |= walk.bits(1)? as i32;
            let count = i32::from(self.counts[len]);
            if code - first < count {
                return self.symbols.get((index + code - first) as usize).copied();
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        None
    }
}

const WALK_LENGTH_BASE: [u32; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const WALK_LENGTH_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const WALK_DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// True when counted stored-block copy work exceeds the
/// budget. Any malformation defers (false): the decoder
/// refuses it, and work already counted is the only part
/// that can have been charged.
fn deflate_stored_copy_over_budget(segments: &[&[u8]], expected_out: u64) -> bool {
    let total: u64 = segments.iter().map(|s| s.len() as u64).sum();
    if total < 2 {
        return false;
    }
    let mut walk = DeflateWalk {
        segments,
        seg: 0,
        pos: 0,
        bit_buf: 0,
        bit_len: 0,
        consumed: 0,
        total,
    };
    // Zlib header.
    if walk.skip_bytes(2).is_none() {
        return false;
    }
    let mut copy_work: u64 = 0;
    let mut symbols: u64 = 0;
    let mut output: u64 = 0;
    loop {
        let Some(final_block) = walk.bits(1) else {
            return false;
        };
        let Some(block_type) = walk.bits(2) else {
            return false;
        };
        match block_type {
            0 => {
                walk.align_byte();
                let (Some(len_lo), Some(len_hi), Some(nlen_lo), Some(nlen_hi)) =
                    (walk.bits(8), walk.bits(8), walk.bits(8), walk.bits(8))
                else {
                    return false;
                };
                let len = u64::from(len_lo | (len_hi << 8));
                if (len as u16) != !(nlen_lo | (nlen_hi << 8)) as u16 {
                    return false;
                }
                copy_work = copy_work.saturating_add(walk.remaining());
                if copy_work > MAX_STORED_COPY_BYTES {
                    return true;
                }
                output = output.saturating_add(len);
                if output > expected_out || walk.skip_bytes(len).is_none() {
                    return false;
                }
            }
            1 | 2 => {
                symbols += DEFLATE_BLOCK_CHARGE;
                if symbols > MAX_DEFLATE_WALK_SYMBOLS {
                    return true;
                }
                let (lit, dist) = if block_type == 1 {
                    let mut lit_lengths = [0u8; 288];
                    lit_lengths[..144].fill(8);
                    lit_lengths[144..256].fill(9);
                    lit_lengths[256..280].fill(7);
                    lit_lengths[280..].fill(8);
                    match (WalkHuffman::new(&lit_lengths), WalkHuffman::new(&[5u8; 30])) {
                        (Some(l), Some(d)) => (l, d),
                        _ => return false,
                    }
                } else {
                    let (Some(hlit), Some(hdist), Some(hclen)) =
                        (walk.bits(5), walk.bits(5), walk.bits(4))
                    else {
                        return false;
                    };
                    let (hlit, hdist, hclen) =
                        (hlit as usize + 257, hdist as usize + 1, hclen as usize + 4);
                    const ORDER: [usize; 19] = [
                        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
                    ];
                    let mut code_lengths = [0u8; 19];
                    for &slot in &ORDER[..hclen] {
                        let Some(v) = walk.bits(3) else {
                            return false;
                        };
                        code_lengths[slot] = v as u8;
                    }
                    let Some(code_huff) = WalkHuffman::new(&code_lengths) else {
                        return false;
                    };
                    let mut lengths = vec![0u8; hlit + hdist];
                    let mut i = 0usize;
                    while i < lengths.len() {
                        let Some(symbol) = code_huff.decode(&mut walk) else {
                            return false;
                        };
                        match symbol {
                            0..=15 => {
                                lengths[i] = symbol as u8;
                                i += 1;
                            }
                            16 => {
                                if i == 0 {
                                    return false;
                                }
                                let Some(extra) = walk.bits(2) else {
                                    return false;
                                };
                                let repeat = extra as usize + 3;
                                if i + repeat > lengths.len() {
                                    return false;
                                }
                                let prev = lengths[i - 1];
                                for _ in 0..repeat {
                                    lengths[i] = prev;
                                    i += 1;
                                }
                            }
                            17 | 18 => {
                                let (count_bits, base) =
                                    if symbol == 17 { (3, 3) } else { (7, 11) };
                                let Some(extra) = walk.bits(count_bits) else {
                                    return false;
                                };
                                let repeat = extra as usize + base;
                                if i + repeat > lengths.len() {
                                    return false;
                                }
                                i += repeat;
                            }
                            _ => return false,
                        }
                    }
                    match (
                        WalkHuffman::new(&lengths[..hlit]),
                        WalkHuffman::new(&lengths[hlit..]),
                    ) {
                        (Some(l), Some(d)) => (l, d),
                        _ => return false,
                    }
                };
                loop {
                    symbols += 1;
                    if symbols > MAX_DEFLATE_WALK_SYMBOLS {
                        // Past the walk budget the remaining
                        // stream is unexamined: a stored-block
                        // flood hidden there copies quadratically
                        // in the decoder. Refuse when enough
                        // stream remains to hide one (legitimate
                        // literal-heavy streams have consumed
                        // nearly all input by this symbol count,
                        // since their codes are ~8 bits each).
                        // 1-bit literal codes exhaust the symbol
                        // budget in ~4 MiB, leaving a remainder
                        // whose stored-block copy work is
                        // quadratic in its size: even 2 MiB
                        // hides ~360 GiB of copying. 64 KiB
                        // bounds the hidden copy to ~400 MiB.
                        return walk.remaining() > 64 * 1024;
                    }
                    let Some(symbol) = lit.decode(&mut walk) else {
                        return false;
                    };
                    match symbol {
                        0..=255 => output += 1,
                        256 => break,
                        257..=285 => {
                            let idx = usize::from(symbol - 257);
                            let Some(extra) = walk.bits(WALK_LENGTH_EXTRA[idx]) else {
                                return false;
                            };
                            output += u64::from(WALK_LENGTH_BASE[idx] + extra);
                            let Some(dist_symbol) = dist.decode(&mut walk) else {
                                return false;
                            };
                            if dist_symbol >= 30
                                || walk
                                    .bits(WALK_DIST_EXTRA[usize::from(dist_symbol)])
                                    .is_none()
                            {
                                return false;
                            }
                        }
                        _ => return false,
                    }
                    if output > expected_out {
                        return false;
                    }
                }
            }
            _ => return false,
        }
        if final_block == 1 {
            return false;
        }
    }
}

/// PNG budgets from IHDR geometry: bit depth (byte 24) and
/// color type (byte 25) fix the bytes per pixel, so the raw
/// inflated size is known before any IDAT is touched.
/// Peak charges
/// every simultaneous buffer: inflated scanlines, the ARGB
/// raster, the decoder's prev/cur row copies (a 64M-wide
/// 1-row RGBA image otherwise peaks near 1 GiB), and its
/// retained IDAT copy and the largest chunk's CRC copy.
/// The IDAT total is also ratio-capped against the inflated
/// size (a sane encoder never expands past ~9/8 of raw),
/// and stored-block copy work is budgeted separately
/// below, since a flood fits inside the ratio cap.
fn png_peak(data: &[u8], w: u64, h: u64) -> Option<u64> {
    let (Some(&bit_depth), Some(&color_type), Some(&interlace)) =
        (data.get(24), data.get(25), data.get(28))
    else {
        // Truncated IHDR: the decoder refuses the truncated
        // chunk before any CRC/retention work.
        return Some(0);
    };
    // Spec-invalid IHDR fields are refused by the decoder
    // only after its full chunk walk (per-chunk CRC copy,
    // IDAT retention), so deferring here at peak 0 bypassed
    // the chunk cap and charged nothing for that work.
    // Refuse them in the sniff; no legitimate image is lost.
    if data.get(26) != Some(&0) || data.get(27) != Some(&0) {
        return None;
    }
    let channels: u64 = match color_type {
        0 | 3 => 1,
        2 => 3,
        4 => 2,
        6 => 4,
        _ => return None,
    };
    let depth_ok = match color_type {
        0 => matches!(bit_depth, 1 | 2 | 4 | 8 | 16),
        3 => matches!(bit_depth, 1 | 2 | 4 | 8),
        _ => matches!(bit_depth, 8 | 16),
    };
    if !depth_ok || interlace > 1 {
        return None;
    }
    // Exact inflated size, Adam7 passes included: per-pass
    // row/filter rounding dominates narrow interlaced
    // images (8x8M 1-bit: 30 MB actual vs 16 MB estimated
    // non-interlaced), and ignoring it both false-refused
    // legitimate interlaced IDAT under the ratio cap and
    // undercharged peak.
    let passes: &[(u64, u64, u64, u64)] = if interlace == 1 {
        &[
            (0, 0, 8, 8),
            (4, 0, 8, 8),
            (0, 4, 4, 8),
            (2, 0, 4, 4),
            (0, 2, 2, 4),
            (1, 0, 2, 2),
            (0, 1, 1, 2),
        ]
    } else {
        &[(0, 0, 1, 1)]
    };
    let mut inflated: u64 = 0;
    let mut max_row_bytes: u64 = 0;
    for &(x_start, y_start, x_step, y_step) in passes {
        if w <= x_start || h <= y_start {
            continue;
        }
        let pass_w = (w - x_start).div_ceil(x_step);
        let pass_h = (h - y_start).div_ceil(y_step);
        let row_bytes = pass_w
            .checked_mul(channels)
            .and_then(|n| n.checked_mul(u64::from(bit_depth)))
            .map(|n| n.div_ceil(8))?;
        max_row_bytes = max_row_bytes.max(row_bytes);
        inflated = inflated.checked_add((row_bytes + 1).checked_mul(pass_h)?)?;
    }
    if inflated > MAX_INFLATED_BYTES {
        return None;
    }
    // Chunk walk: IDAT total/segments, largest chunk (the
    // decoder copies every chunk for its CRC check, beside
    // the retained IDAT), and chunk count. Malformed
    // framing defers to the decoder (which refuses it), but
    // counts already accumulated still charge.
    let mut idat_total: u64 = 0;
    let mut idat_segments: Vec<&[u8]> = Vec::new();
    let mut max_chunk: u64 = 0;
    let mut chunks: u64 = 0;
    let mut pos = 8usize;
    while pos + 8 <= data.len() {
        chunks += 1;
        if chunks > 262_144 {
            return None;
        }
        let Some(len) = be_u32(data, pos).map(u64::from) else {
            break;
        };
        let Some(kind) = data.get(pos + 4..pos + 8) else {
            break;
        };
        max_chunk = max_chunk.max(len);
        let Some(next) = (pos as u64).checked_add(12 + len) else {
            break;
        };
        if next > data.len() as u64 {
            break;
        }
        if kind == b"IDAT" {
            idat_total = idat_total.saturating_add(len);
            idat_segments.push(&data[pos + 8..pos + 8 + len as usize]);
        }
        pos = next as usize;
        if kind == b"IEND" {
            break;
        }
    }
    if idat_total > inflated + inflated / 8 + 1024 * 1024 {
        return None;
    }
    if deflate_stored_copy_over_budget(&idat_segments, inflated) {
        return None;
    }
    // The decoder's inflate output and retained IDAT are
    // Vecs grown by push/append, so their capacities are
    // the next power of two past the length, not the length:
    // charging exact sizes classified a just-over-128 MiB
    // inflated stream (256 MiB capacity) as light.
    let capacity = |n: u64| n.checked_next_power_of_two().unwrap_or(u64::MAX);
    let peak = capacity(inflated)
        .checked_add(
            w.checked_mul(h)
                .and_then(|px| px.checked_mul(4))
                .unwrap_or(u64::MAX),
        )
        .and_then(|n| n.checked_add(max_row_bytes.saturating_mul(2)))
        .and_then(|n| n.checked_add(capacity(idat_total)))
        // Stored-block path copies the remaining IDAT
        // beside the retained copy and inflate output.
        .and_then(|n| n.checked_add(idat_total))
        .and_then(|n| n.checked_add(max_chunk));
    match peak {
        Some(n) if n <= MAX_PEAK_BYTES => Some(n),
        _ => None,
    }
}

/// Estimated peak decoder bytes, or `None` when the source
/// is over a budget and must be refused before decode.
/// The estimate also weights the decode gate: a decode
/// whose peak plus stream buffer passes half the ceiling
/// runs exclusively, so the host-wide peak respects the
/// same ceiling as a single decode.
fn sniff_peak(data: &[u8]) -> Option<u64> {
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
        // The first-page raster is bounded at 1200x1600, but
        // the document copy, decoded streams (256 MiB stream
        // cap in render), and full-size image XObjects live
        // beside it: charging the raster alone classified
        // PDFs light and ran two concurrently. Charge a
        // heavy peak so PDFs decode exclusively. Honest
        // limit: render's FlateDecode inflates without an
        // output cap before its stream check, so a crafted
        // stream can still exceed this in a single decode;
        // that bound belongs in render.
        return Some(448 * 1024 * 1024 + data.len() as u64);
    }
    if !raster_wins_over_pdf && render::svg::is_svg(data) {
        // 1 MiB input cap, 1024px dimension cap with 2x
        // supersampling, plus the char Vec and element tree.
        return Some(48 * 1024 * 1024 + data.len() as u64);
    }
    // A PNG whose first chunk is not a 13-byte IHDR is
    // refused by the decoder after copying/CRC-ing that
    // chunk; refuse it here instead of deferring at peak 0.
    if data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10])
        && sniff_source_dimensions(data).is_none()
    {
        return None;
    }
    let mut peak: u64 = 0;
    if data.starts_with(&[0xFF, 0xD8]) {
        peak = peak.max(jpeg_peak(data)?);
    }
    let dims = sniff_source_dimensions(data);
    if let Some((w, h)) = dims {
        if dims_over_cap(w, h) {
            return None;
        }
        let pixels = w * h;
        if data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
            peak = peak.max(png_peak(data, w, h)?);
        } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
            peak = peak.max(gif_peak(data, pixels)?);
        } else if data.starts_with(b"BM") {
            // Raster beside the input; pixel data is exact-
            // length checked against the stream cap.
            peak = peak.max(pixels.saturating_mul(4));
        } else if data.len() >= 2 && data[0] == b'P' {
            // ASCII PPM/PGM: the decoder allocates a String
            // per sample token, so sample count is work, not
            // just geometry. Binary variants are
            // input-linear and keep the full source cap.
            if matches!(data[1], b'2' | b'3') && pixels > 8_000_000 {
                return None;
            }
            // Sample Vec<u32> per channel beside the raster.
            let channels: u64 = if matches!(data[1], b'3' | b'6') { 3 } else { 1 };
            peak = peak.max(pixels.saturating_mul(4 * (channels + 1)));
        }
    }
    if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        // Inner-chunk/frame budgets apply even when the first
        // chunk declares no canvas (VP8/VP8L stills sniff
        // above; VP8X canvas is `dims`).
        peak = peak.max(webp_peak(data, dims)?);
    }
    // The resident stream buffer lives beside every decoder
    // buffer, so it is part of the peak, and the ceiling is
    // enforced here once for every format (per-format
    // helpers mostly check, but e.g. PPM and the WebP chunk
    // charge could return past it unrefused).
    let peak = peak.saturating_add(data.len() as u64);
    if peak > MAX_PEAK_BYTES {
        return None;
    }
    Some(peak)
}

#[cfg(test)]
fn sniffed_source_over_cap(data: &[u8]) -> bool {
    sniff_peak(data).is_none()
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
        // Sniff under its own gate first: the header walks
        // (JPEG segments, PPM comments, GIF/WebP frame
        // counts, PNG block walk) scan up to the 32 MiB
        // stream, and that CPU belongs inside a concurrency
        // bound. The sniffed peak then weights the decode
        // gate, so two at-ceiling decodes never run together
        // inside Explorer.
        let peak = {
            let _sniff_permit = DecodePermit::acquire_sniff()?;
            sniff_peak(data)?
        };
        // The scaled output (up to cx^2 ARGB) is allocated
        // beside the source raster inside the gate; charge
        // it to the weight so a large-cx preview of an
        // at-ceiling source runs exclusively.
        // The scaled output lives beside the source, so it
        // counts against the peak ceiling, not only the
        // gate weight: an at-ceiling source at cx=4096
        // otherwise peaked 64 MiB past the ceiling. Clamp
        // cx to what the remaining budget holds.
        let budget = MAX_PEAK_BYTES.saturating_sub(peak);
        let max_cx = ((budget / 4) as f64).sqrt() as u32;
        let cx = cx.min(max_cx.max(1));
        let output_bytes = u64::from(cx) * u64::from(cx) * 4;
        let weight = if peak.saturating_add(output_bytes) > HEAVY_DECODE_BYTES {
            MAX_CONCURRENT_DECODES
        } else {
            1
        };
        let _permit = DecodePermit::acquire_decode(weight)?;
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

/// `DllGetClassObject` out-parameter postcondition, as a
/// decision: `Some(hr)` is the final answer, `None` means
/// a factory was produced with `S_OK` and the call may
/// proceed. A null factory is failure whatever the
/// platform claimed -- `S_OK` (or any other SUCCEEDED
/// code such as `S_FALSE`) with a null `*out` is a
/// false-ready factory Explorer would dereference, so it
/// normalizes to `E_FAIL`; a genuine failure code passes
/// through. A produced object under a non-`S_OK` code is
/// likewise failure (the caller Releases it first).
fn class_object_result(hr: HResult, produced_null: bool) -> Option<HResult> {
    if produced_null {
        Some(if hr < 0 { hr } else { windows_com::E_FAIL })
    } else if hr != windows_com::S_OK {
        Some(if hr < 0 { hr } else { windows_com::E_FAIL })
    } else {
        None
    }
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
    // Snapshot both GUIDs once and hand the platform the
    // snapshots, not the caller's pointers: the pin
    // decision below must describe the factory actually
    // produced, and a caller mutating its GUIDs concurrently
    // must not be able to get a preview factory while the
    // snapshot said thumbnail (pin never set).
    // SAFETY: `clsid`/`iid` are non-null and aligned per the
    // checks above; reading them is under this fn's COM
    // contract.
    let requested = unsafe { *clsid };
    let requested_iid = unsafe { *iid };
    let hr = guarded(windows_com::E_FAIL, || {
        ensure_decoder_registered();
        // SAFETY: snapshots are valid aligned GUIDs; `out`
        // is forwarded under this fn's COM contract.
        unsafe { windows_com::dll_get_class_object(&requested, &requested_iid, out) }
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
    if produced.is_null() {
        // Null factory: failure whatever was claimed.
        // S_OK/S_FALSE here is the false-ready outcome
        // this postcondition exists to prevent.
        return class_object_result(hr, true).unwrap_or(windows_com::E_FAIL);
    }
    // Only S_OK is success here: a positive non-S_OK code
    // (S_FALSE) with a produced object is a false-ready
    // factory, released and reported as failure below.
    if hr != windows_com::S_OK {
        // Release under the panic guard with the vtable
        // pointer validated: this cleanup runs precisely
        // when the platform may have panicked mid-construction,
        // and a panic in Release must not unwind into Explorer.
        guarded((), || unsafe {
            if !(produced as usize)
                .is_multiple_of(std::mem::align_of::<*const windows_com::IUnknownVtbl>())
            {
                return;
            }
            let vtbl = *(produced as *const *const windows_com::IUnknownVtbl);
            if !vtbl.is_null()
                && (vtbl as usize).is_multiple_of(std::mem::align_of::<windows_com::IUnknownVtbl>())
                && ((*vtbl).release as usize) != 0
            {
                ((*vtbl).release)(produced);
            }
        });
        unsafe { *out = std::ptr::null_mut() };
        return class_object_result(hr, false).unwrap_or(windows_com::E_FAIL);
    }
    if cfg!(windows) && hr == windows_com::S_OK && requested == windows_com::CLSID_PREVIEW {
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
        // DllCanUnloadNow may only answer S_OK/S_FALSE; a
        // platform error is reported as S_FALSE (keep
        // loaded), never passed through verbatim.
        if platform() != windows_com::S_OK {
            return windows_com::S_FALSE;
        }
        if pinned() {
            continue;
        }
        if platform() != windows_com::S_OK {
            return windows_com::S_FALSE;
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
        // unload must become S_OK once they drain. On Windows
        // the preview-handler test may have run first and
        // permanently pinned the DLL (preview window class),
        // so the S_OK poll is off-Windows only.
        #[cfg(not(windows))]
        {
            let deadline = Instant::now() + Duration::from_secs(10);
            while DllCanUnloadNow() != windows_com::S_OK {
                assert!(Instant::now() < deadline, "DLL never became unloadable");
                std::thread::sleep(Duration::from_millis(10));
            }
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
        let held1 = DecodePermit::acquire_from(gate, Duration::from_secs(5), 1).unwrap();
        let held2 = DecodePermit::acquire_from(gate, Duration::from_secs(5), 1).unwrap();
        let (tx, rx) = mpsc::channel::<u32>();
        let spawn_waiter = |id: u32, wait: Duration| {
            let tx = tx.clone();
            std::thread::spawn(move || {
                if let Some(_permit) = DecodePermit::acquire_from(gate, wait, 1) {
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

#[cfg(test)]
mod shelldll6_tests {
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
    fn alph_subtract_repeat_refused_not_deferred() {
        // Compressed ALPH whose VP8L prefix repeats
        // subtract-green: the over-budget signal must refuse,
        // not overflow the peak arithmetic into a defer.
        let mut alph = vec![1u8];
        alph.extend_from_slice(&pack_bits(&[(1, 1), (2, 2), (1, 1), (2, 2), (0, 1)]));
        let data = webp(&[vp8x(16, 0x10), riff_chunk(b"ALPH", &alph), vp8(16)]);
        assert!(sniffed_source_over_cap(&data));
        assert!(decode_thumbnail(&data, 256).is_none());
        // A benign compressed ALPH header passes the sniff.
        let ok = webp(&[vp8x(16, 0x10), riff_chunk(b"ALPH", &[1]), vp8(16)]);
        assert!(!sniffed_source_over_cap(&ok));
    }

    #[test]
    fn vp8l_subtract_flood_behind_predictor_refused() {
        // Predictor transform first (unparseable subimage),
        // then a subtract-green flood: the period-3 pattern
        // run in the remaining stream refuses it.
        let mut payload = vec![0x2f];
        let bits = 15u32 | (15 << 14);
        payload.extend_from_slice(&bits.to_le_bytes());
        payload.extend_from_slice(&pack_bits(&[(1, 1), (0, 2), (0, 3)]));
        for _ in 0..16 {
            payload.extend_from_slice(&[0x6D, 0xDB, 0xB6]);
        }
        let data = webp(&[riff_chunk(b"VP8L", &payload)]);
        assert!(sniffed_source_over_cap(&data));
        // Predictor alone, no flood pattern, passes.
        let mut payload = vec![0x2f];
        payload.extend_from_slice(&bits.to_le_bytes());
        payload.extend_from_slice(&pack_bits(&[(1, 1), (0, 2), (0, 3), (0, 8)]));
        let ok = webp(&[riff_chunk(b"VP8L", &payload)]);
        assert!(!sniffed_source_over_cap(&ok));
    }

    #[test]
    fn alph_subimage_charge_exact_for_narrow_image() {
        // 1x16383: exact tile-4 subimage is
        // ceil(1/4)*ceil(16383/4)*4 = 16384 bytes; area-only
        // arithmetic charged a quarter of that.
        let mut payload = vec![0, 0, 0, 0x9d, 0x01, 0x2a];
        payload.extend_from_slice(&1u16.to_le_bytes());
        payload.extend_from_slice(&16383u16.to_le_bytes());
        let alph = AlphInfo {
            header: 1,
            charge_units: 0,
            meta_tile: Some(4),
            cache_bits: Some(0),
            over_budget: false,
        };
        let (peak, raster) =
            webp_image_peak_bytes(b"VP8 ", &payload, Some(alph), &std::cell::Cell::new(0)).unwrap();
        let pixels = 16383u64;
        assert_eq!(raster, pixels * 4);
        // raster + VP8 planes/macroblocks + ALPH 8 B/px +
        // exact subimage allowance + meta-group worst case
        // at cache_bits 0 (176 MiB).
        let mb_rows = 16383u64.div_ceil(16);
        let planes = 16 * (mb_rows * 16) + 2 * 8 * (mb_rows * 8) + mb_rows * 32;
        assert_eq!(
            peak,
            raster + planes + pixels * 8 + 16384 + 176 * 1024 * 1024
        );
    }

    fn png_header(w: u32, h: u32, bit_depth: u8, color_type: u8, interlace: u8) -> Vec<u8> {
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&w.to_be_bytes());
        png.extend_from_slice(&h.to_be_bytes());
        png.extend_from_slice(&[bit_depth, color_type, 0, 0, interlace]);
        png.extend_from_slice(&[0; 4]);
        png
    }

    #[test]
    fn png_interlaced_inflated_size_exact() {
        // 8x8,000,000 1-bit grayscale Adam7: exact inflated
        // is 30,000,000 bytes, so a 29 MB IDAT is legitimate
        // and must not be ratio-refused; the same IDAT on
        // the non-interlaced geometry (16 MB inflated) is
        // past the ratio cap.
        let mut interlaced = png_header(8, 8_000_000, 1, 0, 1);
        interlaced.extend_from_slice(&29_000_000u32.to_be_bytes());
        interlaced.extend_from_slice(b"IDAT");
        interlaced.resize(interlaced.len() + 29_000_000 + 4, 0);
        assert!(!sniffed_source_over_cap(&interlaced));
        let mut plain = png_header(8, 8_000_000, 1, 0, 0);
        plain.extend_from_slice(&29_000_000u32.to_be_bytes());
        plain.extend_from_slice(b"IDAT");
        plain.resize(plain.len() + 29_000_000 + 4, 0);
        assert!(sniffed_source_over_cap(&plain));
    }

    #[test]
    fn png_stored_block_copy_flood_refused() {
        // Empty stored blocks: 5 bytes each, quadratic copy
        // work in the decoder, inside the IDAT ratio cap for
        // a 4000x4000 grayscale geometry.
        let mut idat = vec![0x78, 0x01];
        for _ in 0..100_000 {
            idat.extend_from_slice(&[0, 0, 0, 0xFF, 0xFF]);
        }
        let mut png = png_header(4_000, 4_000, 8, 0, 0);
        png.extend_from_slice(&(idat.len() as u32).to_be_bytes());
        png.extend_from_slice(b"IDAT");
        png.extend_from_slice(&idat);
        png.extend_from_slice(&[0; 4]);
        assert!(sniffed_source_over_cap(&png));
        // Walker directly: a fixed-Huffman block (end-of-block
        // only) before the stored flood does not hide it.
        let mut payload = vec![0x78, 0x01];
        // final=0, type=01, EOB (7 zero bits), then stored
        // blocks byte-aligned from bit 10.
        let mut bits: Vec<(u32, u32)> = vec![(0, 1), (1, 2), (0, 7)];
        let mut total: u32 = 10;
        for _ in 0..100_000 {
            bits.push((0, 1));
            bits.push((0, 2));
            total += 3;
            let pad = (8 - total % 8) % 8;
            if pad > 0 {
                bits.push((0, pad));
                total += pad;
            }
            bits.push((0, 16)); // LEN
            bits.push((0xFFFF, 16)); // NLEN
            total += 32;
        }
        payload.extend_from_slice(&pack_bits(&bits));
        assert!(deflate_stored_copy_over_budget(&[&payload], 16_000_000));
        // One legitimate stored block passes.
        let mut ok = vec![0x78, 0x01, 1, 4, 0, 0xFB, 0xFF];
        ok.extend_from_slice(&[0, 1, 2, 3]);
        assert!(!deflate_stored_copy_over_budget(&[&ok], 16_000_000));
    }

    fn gif_frames(canvas: u16, disposals: &[u8], comment_after: Option<usize>) -> Vec<u8> {
        let mut gif = b"GIF89a".to_vec();
        gif.extend_from_slice(&canvas.to_le_bytes());
        gif.extend_from_slice(&canvas.to_le_bytes());
        gif.extend_from_slice(&[0, 0, 0]);
        for &d in disposals {
            gif.extend_from_slice(&[0x21, 0xF9, 4, d << 2, 0, 0, 0, 0]);
            gif.push(0x2C);
            gif.extend_from_slice(&0u16.to_le_bytes());
            gif.extend_from_slice(&0u16.to_le_bytes());
            gif.extend_from_slice(&1u16.to_le_bytes());
            gif.extend_from_slice(&1u16.to_le_bytes());
            gif.push(0);
            gif.push(2);
            gif.extend_from_slice(&[1, 0, 0]);
        }
        if let Some(bytes) = comment_after {
            gif.extend_from_slice(&[0x21, 0xFE]);
            let mut left = bytes;
            while left > 0 {
                let n = left.min(255);
                gif.push(n as u8);
                gif.resize(gif.len() + n, b'x');
                left -= n;
            }
            gif.push(0);
        }
        gif.push(0x3B);
        gif
    }

    #[test]
    fn gif_disposal3_not_latched_and_extension_charged() {
        // Disposal-3 frame then a plain frame passes; the
        // saved canvas is charged only to its own frame.
        assert!(!sniffed_source_over_cap(&gif_frames(5_656, &[3, 0], None)));
        // Trailing disposal-3 GCE with no following frame
        // charges no phantom saved canvas.
        let mut trailing = gif_frames(8_000, &[0], None);
        trailing.pop();
        trailing.extend_from_slice(&[0x21, 0xF9, 4, 3 << 2, 0, 0, 0, 0, 0x3B]);
        assert!(!sniffed_source_over_cap(&trailing));
        // A 26 MiB comment extension after an at-cap frame is
        // copied beside canvas + retained clone: refused.
        assert!(sniffed_source_over_cap(&gif_frames(
            8_000,
            &[0],
            Some(26 * 1024 * 1024)
        )));
    }

    #[test]
    fn decode_gate_heavy_permit_is_exclusive() {
        let gate: &'static DecodeGate = Box::leak(Box::new(DecodeGate {
            slots: Mutex::new(DecodeSlots::default()),
            cvar: Condvar::new(),
        }));
        let heavy = DecodePermit::acquire_from(gate, Duration::from_secs(5), 2).unwrap();
        assert!(DecodePermit::acquire_from(gate, Duration::from_millis(30), 1).is_none());
        drop(heavy);
        let light1 = DecodePermit::acquire_from(gate, Duration::from_secs(5), 1).unwrap();
        let light2 = DecodePermit::acquire_from(gate, Duration::from_secs(5), 1).unwrap();
        assert!(DecodePermit::acquire_from(gate, Duration::from_millis(30), 2).is_none());
        drop(light1);
        drop(light2);
    }

    #[test]
    fn unload_decision_maps_platform_error_to_s_false() {
        assert_eq!(
            unload_decision(|| false, || windows_com::E_FAIL),
            windows_com::S_FALSE
        );
    }
}

#[cfg(test)]
mod shelldll7_tests {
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

    fn vp8x(canvas: u32, flags: u8) -> Vec<u8> {
        let mut payload = vec![flags, 0, 0, 0];
        payload.extend_from_slice(&(canvas - 1).to_le_bytes()[..3]);
        payload.extend_from_slice(&(canvas - 1).to_le_bytes()[..3]);
        riff_chunk(b"VP8X", &payload)
    }

    #[test]
    fn pdf_and_svg_charged_not_raster_only() {
        // PDF: heavy charge (exclusive decode), not the
        // 1200x1600 raster alone.
        let pdf = b"%PDF-1.7\n1 0 obj<</Type/Catalog>>endobj\n%%EOF";
        let peak = sniff_peak(pdf).expect("pdf admitted");
        assert!(peak > HEAVY_DECODE_BYTES, "pdf peak {peak} must be heavy");
        // SVG: explicit bounded charge, not zero.
        let svg = br#"<svg xmlns="http://www.w3.org/2000/svg" width="8" height="8"></svg>"#;
        let peak = sniff_peak(svg).expect("svg admitted");
        assert!(peak >= 48 * 1024 * 1024);
        assert!(peak <= HEAVY_DECODE_BYTES);
    }

    #[test]
    fn gif_canvas_charged_without_frames_and_truncated_payload() {
        // Trailer immediately after an at-cap header: the
        // decoder still zeroes a 256 MB canvas.
        let mut gif = b"GIF89a".to_vec();
        gif.extend_from_slice(&8_000u16.to_le_bytes());
        gif.extend_from_slice(&8_000u16.to_le_bytes());
        gif.extend_from_slice(&[0, 0, 0, 0x3B]);
        let peak = sniff_peak(&gif).expect("gif admitted");
        assert!(peak >= 64_000_000 * 4, "canvas charge missing: {peak}");
        // Truncated frame payload after retained frames is
        // copied by the decoder before refusal: charged
        // with growth, pushing this past the ceiling.
        let mut gif = b"GIF89a".to_vec();
        gif.extend_from_slice(&2_000u16.to_le_bytes());
        gif.extend_from_slice(&2_000u16.to_le_bytes());
        gif.extend_from_slice(&[0, 0, 0]);
        for i in 0..11 {
            if i == 10 {
                gif.extend_from_slice(&[0x21, 0xF9, 4, 3 << 2, 0, 0, 0, 0]);
            }
            gif.push(0x2C);
            gif.extend_from_slice(&0u16.to_le_bytes());
            gif.extend_from_slice(&0u16.to_le_bytes());
            gif.extend_from_slice(&1u16.to_le_bytes());
            gif.extend_from_slice(&1u16.to_le_bytes());
            gif.push(0);
            gif.push(2);
            gif.extend_from_slice(&[1, 0, 0]);
        }
        gif.push(0x2C);
        gif.extend_from_slice(&0u16.to_le_bytes());
        gif.extend_from_slice(&0u16.to_le_bytes());
        gif.extend_from_slice(&1u16.to_le_bytes());
        gif.extend_from_slice(&1u16.to_le_bytes());
        gif.push(0);
        gif.push(2);
        // ~31 MiB of sub-blocks, no terminator.
        let mut left = 31 * 1024 * 1024usize;
        while left > 0 {
            let n = left.min(255);
            gif.push(n as u8);
            gif.resize(gif.len() + n, 0);
            left -= n;
        }
        let peak = sniff_peak(&gif).expect("truncated gif charged, not deferred");
        assert!(
            peak > HEAVY_DECODE_BYTES,
            "truncated payload must make it heavy: {peak}"
        );
    }

    #[test]
    fn webp_animated_canvas_charged_without_frames() {
        // Animated VP8X + ANIM, no ANMF: decoder zeroes the
        // canvas before refusing "without frames".
        let data = webp(&[vp8x(8_000, 0x02), riff_chunk(b"ANIM", &[0; 6])]);
        let peak = sniff_peak(&data).expect("admitted");
        assert!(peak >= 64_000_000 * 4, "canvas charge missing: {peak}");
        // Short ANMF likewise.
        let data = webp(&[
            vp8x(8_000, 0x02),
            riff_chunk(b"ANIM", &[0; 6]),
            riff_chunk(b"ANMF", &[0; 4]),
        ]);
        let peak = sniff_peak(&data).expect("admitted");
        assert!(peak >= 64_000_000 * 4);
    }

    #[test]
    fn png_invalid_ihdr_and_missing_ihdr_refused() {
        let png = |bit_depth: u8, color_type: u8| {
            let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
            png.extend_from_slice(&13u32.to_be_bytes());
            png.extend_from_slice(b"IHDR");
            png.extend_from_slice(&16u32.to_be_bytes());
            png.extend_from_slice(&16u32.to_be_bytes());
            png.extend_from_slice(&[bit_depth, color_type, 0, 0, 0]);
            png.extend_from_slice(&[0; 4]);
            png
        };
        assert!(sniffed_source_over_cap(&png(8, 1))); // bad color type
        assert!(sniffed_source_over_cap(&png(16, 3))); // palette depth 16
        assert!(sniffed_source_over_cap(&png(3, 6))); // bad bit depth
        assert!(!sniffed_source_over_cap(&png(8, 6)));
        // First chunk not IHDR.
        let mut data = vec![137, 80, 78, 71, 13, 10, 26, 10];
        data.extend_from_slice(&4u32.to_be_bytes());
        data.extend_from_slice(b"tEXt");
        data.extend_from_slice(&[0; 8]);
        assert!(sniffed_source_over_cap(&data));
    }

    #[test]
    fn png_inflate_capacity_charged() {
        // 4096x4097 RGBA16: inflated just over 128 MiB, so
        // the decoder's Vec capacity is 256 MiB; the peak
        // must classify heavy, not light.
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&4_096u32.to_be_bytes());
        png.extend_from_slice(&4_097u32.to_be_bytes());
        png.extend_from_slice(&[16, 6, 0, 0, 0]);
        png.extend_from_slice(&[0; 4]);
        let peak = sniff_peak(&png).expect("admitted");
        assert!(peak > HEAVY_DECODE_BYTES, "capacity charge missing: {peak}");
    }

    #[test]
    fn deflate_empty_block_flood_and_symbol_cap_flood_refused() {
        // Empty fixed-Huffman blocks: 10 bits each, table
        // rebuild per block in walker and decoder.
        let mut payload = vec![0x78, 0x01];
        // 200k empty fixed blocks: final=0, type=01, EOB.
        let mut cur = 0u32;
        let mut len = 0u32;
        for _ in 0..200_000 {
            for (value, n) in [(0u32, 1u32), (1, 2), (0, 7)] {
                cur |= value << len;
                len += n;
                while len >= 8 {
                    payload.push(cur as u8);
                    cur >>= 8;
                    len -= 8;
                }
            }
        }
        assert!(deflate_stored_copy_over_budget(&[&payload], 64_000_000));
        // Stored flood behind >32M 1-bit literals: dynamic
        // block whose lit table is {0:1, 256:1} (1-bit codes)
        // and dist table {0:1}, then empty stored blocks in
        // the remaining stream. Code-length alphabet is
        // {1:1, 18:1}: symbol 1 = code 0, symbol 18 = code 1.
        let mut bits: Vec<(u32, u32)> = Vec::new();
        bits.push((0, 1)); // final=0
        bits.push((2, 2)); // type=dynamic
        bits.push((0, 5)); // HLIT=257
        bits.push((0, 5)); // HDIST=1
        bits.push((14, 4)); // HCLEN=18 (covers slot 1)
                            // Code lengths in ORDER 16,17,18,0,8,7,9,6,10,5,11,
                            // 4,12,3,13,2,14,1: only 18 and 1 have length 1.
        for slot in [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1] {
            bits.push((u32::from(matches!(slot, 1 | 18)), 3));
        }
        bits.push((0, 1)); // lit[0] length 1 (symbol 1)
        bits.push((1, 1)); // 18: repeat zero
        bits.push((138 - 11, 7));
        bits.push((1, 1)); // 18: repeat zero (255 total)
        bits.push((117 - 11, 7));
        bits.push((0, 1)); // lit[256] length 1
        bits.push((0, 1)); // dist[0] length 1
                           // Header is 90 bits. Literal 0 is code 0, EOB code 1.
        let mut stream = vec![0x78, 0x01];
        let mut cur = 0u32;
        let mut len = 0u32;
        let mut total_bits = 0u64;
        let mut push_bits = |value: u32, n: u32, out: &mut Vec<u8>, total: &mut u64| {
            cur |= value << len;
            len += n;
            *total += u64::from(n);
            while len >= 8 {
                out.push(cur as u8);
                cur >>= 8;
                len -= 8;
            }
        };
        for &(value, n) in &bits {
            push_bits(value, n, &mut stream, &mut total_bits);
        }
        assert_eq!(total_bits, 90);
        for _ in 0..33_000_000 / 8 {
            push_bits(0, 8, &mut stream, &mut total_bits);
        }
        push_bits(1, 1, &mut stream, &mut total_bits); // EOB
        for _ in 0..600_000 {
            push_bits(0, 3, &mut stream, &mut total_bits);
            let pad = ((8 - total_bits % 8) % 8) as u32;
            if pad > 0 {
                push_bits(0, pad, &mut stream, &mut total_bits);
            }
            push_bits(0, 16, &mut stream, &mut total_bits);
            push_bits(0xFFFF, 16, &mut stream, &mut total_bits);
        }
        if len > 0 {
            stream.push(cur as u8);
        }
        assert!(deflate_stored_copy_over_budget(&[&stream], 64_000_000));
    }

    #[test]
    fn gate_light_bypasses_nonrunnable_heavy_head() {
        let gate: &'static DecodeGate = Box::leak(Box::new(DecodeGate {
            slots: Mutex::new(DecodeSlots::default()),
            cvar: Condvar::new(),
        }));
        let active = DecodePermit::acquire_from(gate, Duration::from_secs(5), 1).unwrap();
        use std::sync::mpsc;
        let (tx, rx) = mpsc::channel::<u32>();
        let spawn = |id: u32, weight: usize| {
            let tx = tx.clone();
            std::thread::spawn(move || {
                if let Some(_permit) =
                    DecodePermit::acquire_from(gate, Duration::from_secs(5), weight)
                {
                    let _ = tx.send(id);
                    std::thread::sleep(Duration::from_millis(50));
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
        // Heavy head queues behind the active light decode;
        // a later light must bypass into the idle slot
        // instead of timing out beside it.
        let heavy = spawn(1, 2);
        wait_queued(1);
        let light = spawn(2, 1);
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), 2);
        drop(active);
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), 1);
        heavy.join().unwrap();
        light.join().unwrap();
    }

    #[test]
    fn sniff_peak_never_exceeds_ceiling() {
        // P6 at the source cap nominally charges 1 GiB.
        assert!(sniffed_source_over_cap(b"P6\n8000 8000\n255\n"));
        assert!(!sniffed_source_over_cap(b"P6\n2000 2000\n255\n"));
    }
}

#[cfg(test)]
mod shelldll8_tests {
    use super::*;

    fn gif_header(canvas: u16) -> Vec<u8> {
        let mut gif = b"GIF89a".to_vec();
        gif.extend_from_slice(&canvas.to_le_bytes());
        gif.extend_from_slice(&canvas.to_le_bytes());
        gif.extend_from_slice(&[0, 0, 0]);
        gif
    }

    #[test]
    fn gif_copied_extension_sub_blocks_capped_comment_free() {
        // Application extensions of 1-byte sub-blocks: the
        // decoder allocates a Vec per sub-block, so the
        // aggregate count is capped even though payload
        // bytes are tiny.
        let mut gif = gif_header(16);
        for _ in 0..16 {
            gif.extend_from_slice(&[0x21, 0xFF]);
            for _ in 0..8191 {
                gif.extend_from_slice(&[1, b'x']);
            }
            gif.push(0);
        }
        gif.push(0x3B);
        assert!(sniffed_source_over_cap(&gif));
        // A large comment is skipped without copying: beside
        // a moderate canvas it no longer false-refuses.
        let mut gif = gif_header(4_000);
        gif.extend_from_slice(&[0x21, 0xFE]);
        let mut left = 20 * 1024 * 1024usize;
        while left > 0 {
            let n = left.min(255);
            gif.push(n as u8);
            gif.resize(gif.len() + n, b'x');
            left -= n;
        }
        gif.extend_from_slice(&[0, 0x3B]);
        assert!(!sniffed_source_over_cap(&gif));
    }

    #[test]
    fn vp8l_periodic_transform_flood_refused_constant_exempt() {
        // 27-bit repeating entry pattern (predictor-repeat
        // shape) after a transform header.
        let mut stream = Vec::new();
        let mut cur = 0u64;
        let mut len = 0u32;
        for _ in 0..400 {
            cur |= 0x5A5A5A5u64 << len;
            len += 27;
            while len >= 8 {
                stream.push(cur as u8);
                cur >>= 8;
                len -= 8;
            }
        }
        assert!(periodic_transform_flood(&stream, 0));
        // Constant runs (flat-image entropy) are exempt.
        assert!(!periodic_transform_flood(&vec![0u8; 4096], 0));
        assert!(!periodic_transform_flood(&vec![0xFFu8; 4096], 0));
        // Run boundaries: a non-constant boundary word
        // must not poison the constant run beside it
        // (period 12 over 0xFF + 4095 zero bytes matched
        // as a long zero run whose first word held ones).
        let mut boundary = vec![0xFFu8];
        boundary.resize(4096, 0);
        assert!(!periodic_transform_flood(&boundary, 0));
        let mut boundary = vec![0u8; 4095];
        boundary.push(0xFF);
        assert!(!periodic_transform_flood(&boundary, 0));
        let mut boundary = vec![0xFFu8; 2048];
        boundary.push(0);
        boundary.resize(4097, 0xFF);
        assert!(!periodic_transform_flood(&boundary, 0));
        // A real flood after a constant prefix still
        // refuses: the boundary fix must not exempt it.
        let mut prefixed = vec![0u8; 512];
        prefixed.extend_from_slice(&stream);
        assert!(periodic_transform_flood(&prefixed, 0));
        // Short streams defer.
        assert!(!periodic_transform_flood(&stream[..64], 0));
    }

    #[test]
    fn chief1141_vp8l_periodic_scan_aggregate_budget() {
        // Each chunk: 1x1 VP8L, predictor transform present,
        // zero entropy. The periodic scan runs its full
        // 16 KiB window per chunk and never early-exits on
        // constant data, so without an aggregate budget
        // ~2,000 such chunks in one RIFF forced ~625M
        // scan iterations while memory charges stayed
        // under the ceiling.
        let build = |chunks: usize| {
            let mut payload = vec![0u8; 16_390];
            payload[0] = 0x2f;
            payload[5] = 0x01;
            let mut riff = Vec::new();
            riff.extend_from_slice(b"RIFF");
            riff.extend_from_slice(&0u32.to_le_bytes());
            riff.extend_from_slice(b"WEBP");
            for _ in 0..chunks {
                riff.extend_from_slice(b"VP8L");
                riff.extend_from_slice(&(payload.len() as u32).to_le_bytes());
                riff.extend_from_slice(&payload);
            }
            riff
        };
        // One chunk and exactly-at-budget (128 x 16 KiB =
        // 2 MiB) still sniff; one more chunk refuses.
        assert!(sniff_peak(&build(1)).is_some());
        assert!(sniff_peak(&build(128)).is_some());
        assert!(sniff_peak(&build(129)).is_none());
    }

    #[test]
    fn class_object_s_ok_null_factory_is_failure() {
        // S_OK with a null factory is false-ready: it must
        // normalize to E_FAIL, like S_FALSE/null. Genuine
        // failures pass through; only S_OK + produced
        // proceeds.
        assert_eq!(
            class_object_result(windows_com::S_OK, true),
            Some(windows_com::E_FAIL)
        );
        assert_eq!(
            class_object_result(windows_com::S_FALSE, true),
            Some(windows_com::E_FAIL)
        );
        assert_eq!(
            class_object_result(windows_com::E_FAIL, true),
            Some(windows_com::E_FAIL)
        );
        assert_eq!(
            class_object_result(windows_com::S_FALSE, false),
            Some(windows_com::E_FAIL)
        );
        assert_eq!(class_object_result(windows_com::S_OK, false), None);
    }

    #[test]
    fn vp8l_meta_huffman_groups_charged_true_worst_case() {
        // 16x16 VP8L, no transform, cache_bits 11, meta
        // tile 4: 65,536 groups x full alphabets retain
        // 432 MiB, so the peak is heavy, never light.
        let payload = |prefix: u8| {
            let mut payload = vec![0x2f];
            let bits = 15u32 | (15 << 14);
            payload.extend_from_slice(&bits.to_le_bytes());
            payload.extend_from_slice(&[prefix, 0]);
            payload
        };
        let (peak, _) =
            webp_image_peak_bytes(b"VP8L", &payload(0x76), None, &std::cell::Cell::new(0)).unwrap();
        assert_eq!(peak, 256 * 8 + 64 + 432 * 1024 * 1024);
        assert!(peak > HEAVY_DECODE_BYTES);
        // No color cache: exact cache_bits 0 charge is
        // 176 MiB (136 MiB of symbols alone).
        let (peak, _) =
            webp_image_peak_bytes(b"VP8L", &payload(0x04), None, &std::cell::Cell::new(0)).unwrap();
        assert_eq!(peak, 256 * 8 + 64 + 176 * 1024 * 1024);
        // Meta hidden behind a predictor transform: cache
        // size unknown, so the maximum charge applies.
        let (peak, _) =
            webp_image_peak_bytes(b"VP8L", &payload(0x01), None, &std::cell::Cell::new(0)).unwrap();
        assert_eq!(peak, 256 * 8 + 128 + 432 * 1024 * 1024);
        assert!(peak > HEAVY_DECODE_BYTES);
        assert_eq!(meta_huffman_group_charge(None), 432 * 1024 * 1024);
        assert_eq!(meta_huffman_group_charge(Some(0)), 176 * 1024 * 1024);
    }

    #[test]
    fn jpeg_refinement_charged_by_band_width() {
        let build = |ss: u8, se: u8, scans: usize| {
            let mut jpg = vec![0xFF, 0xD8, 0xFF, 0xC0];
            jpg.extend_from_slice(&11u16.to_be_bytes());
            jpg.push(8);
            jpg.extend_from_slice(&4000u16.to_be_bytes());
            jpg.extend_from_slice(&4000u16.to_be_bytes());
            jpg.extend_from_slice(&[1, 1, 0x11, 0]);
            for _ in 0..scans {
                jpg.extend_from_slice(&[0xFF, 0xDA]);
                jpg.extend_from_slice(&8u16.to_be_bytes());
                jpg.extend_from_slice(&[1, 1, 0, ss, se, 0x10, 0x00]);
            }
            jpg.extend_from_slice(&[0xFF, 0xD9]);
            jpg
        };
        // Full-band refinement: 250k blocks x 16 per scan.
        assert!(sniffed_source_over_cap(&build(1, 63, 9)));
        // Single-coefficient refinement stays admitted.
        assert!(!sniffed_source_over_cap(&build(1, 1, 9)));
    }

    #[test]
    fn walk_huffman_all_zero_table_mirrors_decoder() {
        // Decoder allows an all-zero distance table; the
        // walk must too, or a stored flood hides behind it.
        let table = WalkHuffman::new(&[0u8; 30]).expect("all-zero allowed");
        let seg: &[u8] = &[0xFF];
        let mut walk = DeflateWalk {
            segments: &[seg],
            seg: 0,
            pos: 0,
            bit_buf: 0,
            bit_len: 0,
            consumed: 0,
            total: 1,
        };
        assert_eq!(table.decode(&mut walk), None);
    }
}
