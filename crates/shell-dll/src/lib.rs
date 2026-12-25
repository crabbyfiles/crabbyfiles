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

/// In-flight entry-point/decode calls. `DllCanUnloadNow` only
/// sees platform object/lock counts, which are zero while a
/// `DllGetClassObject`/`DllRegisterServer` call is still
/// executing (and while a decode runs on a fn pointer the host
/// may have stopped refcounting): a concurrent unload check
/// could return `S_OK` and unmap code mid-call. Every entry
/// point and decode holds this guard; unload refuses while
/// any call is in flight. (The preview window class registered
/// in platform still points into the DLL after unload; that
/// pin/unregister fix is platform-side, not reachable here.)
static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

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
}

static DECODE_SLOTS: (Mutex<DecodeSlots>, Condvar) = (
    Mutex::new(DecodeSlots {
        active: 0,
        waiting: 0,
    }),
    Condvar::new(),
);

struct DecodePermit;

impl DecodePermit {
    fn acquire() -> Option<Self> {
        Self::acquire_wait(DECODE_WAIT)
    }

    fn acquire_wait(wait: Duration) -> Option<Self> {
        let (lock, cvar) = &DECODE_SLOTS;
        let deadline = Instant::now().checked_add(wait)?;
        let mut slots = lock.lock().unwrap_or_else(|e| e.into_inner());
        if slots.active < MAX_CONCURRENT_DECODES && slots.waiting == 0 {
            slots.active += 1;
            return Some(Self);
        }
        if slots.waiting >= MAX_DECODE_WAITERS {
            return None;
        }
        slots.waiting += 1;
        loop {
            // Slot check before the deadline check: a slot freed
            // at the deadline instant is taken, not refused.
            if slots.active < MAX_CONCURRENT_DECODES {
                slots.active += 1;
                slots.waiting -= 1;
                // Wake the next waiter if a slot remains.
                if slots.active < MAX_CONCURRENT_DECODES {
                    cvar.notify_one();
                }
                return Some(Self);
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                slots.waiting -= 1;
                return None;
            };
            let (guard, _timeout) = cvar
                .wait_timeout(slots, remaining)
                .unwrap_or_else(|e| e.into_inner());
            slots = guard;
        }
    }
}

impl Drop for DecodePermit {
    fn drop(&mut self) {
        let (lock, cvar) = &DECODE_SLOTS;
        let mut slots = lock.lock().unwrap_or_else(|e| e.into_inner());
        slots.active = slots.active.saturating_sub(1);
        cvar.notify_one();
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

/// Animated GIF composited-pixel budget, counted by walking
/// the block structure exactly as the decoder does. Refuses
/// as soon as the frame count alone breaks the budget, so a
/// malformed tail cannot hide frames already counted; a
/// malformed prefix defers to the decoder, which refuses it
/// before retaining more than the frames counted here.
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
    loop {
        match data.get(pos) {
            Some(0x3B) | None => return false,
            Some(0x21) => {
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
                // Descriptor (9 bytes after introducer), optional
                // local table, LZW minimum code size, sub-blocks.
                let Some(&ipacked) = data.get(pos + 9) else {
                    return false;
                };
                let mut next = pos + 10;
                if ipacked & 0x80 != 0 {
                    next += 3usize << ((ipacked & 0x07) + 1);
                }
                let Some(after) = gif_skip_sub_blocks(data, next + 1) else {
                    return false;
                };
                pos = after;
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
    f: &mut impl FnMut(&[u8], &[u8]) -> bool,
) -> bool {
    let mut pos = start;
    while pos < end {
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

/// WebP container-vs-inner budget: the VP8X canvas is not the
/// decoded size -- the decoder fully decodes the inner
/// VP8/VP8L chunk (up to its 100M-px cap) and only then
/// checks it against the canvas/frame rect. Sniff every
/// inner image chunk (still and per-ANMF-frame) against the
/// source cap, and animated files against the composited
/// budget (canvas x ANMF frames).
fn webp_over_budget(data: &[u8], canvas: Option<(u64, u64)>) -> bool {
    let mut frames: u64 = 0;
    let over = webp_walk_chunks(data, 12, data.len(), &mut |kind, payload| {
        match kind {
            b"VP8 " | b"VP8L" => {
                webp_inner_dimensions(kind, payload).is_some_and(|(w, h)| dims_over_cap(w, h))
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
                // Frame header is 16 bytes, then sub-chunks
                // (optional ALPH, then VP8/VP8L).
                if payload.len() < 16 {
                    return false;
                }
                webp_walk_chunks(payload, 16, payload.len(), &mut |k, p| {
                    matches!(k, b"VP8 " | b"VP8L")
                        && webp_inner_dimensions(k, p).is_some_and(|(w, h)| dims_over_cap(w, h))
                })
            }
            _ => false,
        }
    });
    over
}

/// PNG inflated-scanline budget from IHDR geometry: bit
/// depth (byte 24) and color type (byte 25) fix the bytes
/// per pixel, so the raw inflated size is known before any
/// IDAT is touched. Interlace overhead is within the slack
/// between this estimate and the cap for in-budget images.
fn png_inflated_over_budget(data: &[u8], w: u64, h: u64) -> bool {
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
    let Some(row_bytes) = row_bits.map(|n| n.div_ceil(8) + 1) else {
        return true;
    };
    row_bytes
        .checked_mul(h)
        .is_none_or(|n| n > MAX_INFLATED_BYTES)
}

fn sniffed_source_over_cap(data: &[u8]) -> bool {
    // Dispatch order mirrors `decode_image`: PDF is checked
    // before BMP/PPM there, and `is_pdf` scans the first
    // 1024 bytes, so a BMP/PPM-prefixed PDF polyglot is
    // rendered as a (bounded) PDF page, never decoded as the
    // sniffed raster. Refusing it here would be a false
    // refusal of an image the decoder handles boundedly.
    if render::pdf::is_pdf(data) {
        return false;
    }
    let dims = sniff_source_dimensions(data);
    if let Some((w, h)) = dims {
        if dims_over_cap(w, h) {
            return true;
        }
        if data.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10])
            && png_inflated_over_budget(data, w, h)
        {
            return true;
        }
        if (data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a"))
            && gif_animation_over_budget(data, w * h)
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
    let _in_flight = InFlightGuard::enter();
    guarded(windows_com::E_FAIL, || {
        ensure_decoder_registered();
        // SAFETY: forwarded under this fn's COM contract.
        unsafe { windows_com::dll_get_class_object(clsid, iid, out) }
    })
}

/// Standard COM entry point: `S_OK` when no provider/factory
/// objects or server locks remain and the DLL may unload.
#[no_mangle]
pub extern "system" fn DllCanUnloadNow() -> HResult {
    // On panic, S_FALSE (keep loaded) is the only safe answer:
    // unloading under live objects would dangle their vtables.
    // In-flight entry-point/decode calls also pin the DLL:
    // object/lock counts alone are zero while those execute.
    if IN_FLIGHT.load(Ordering::SeqCst) != 0 {
        return windows_com::S_FALSE;
    }
    guarded(windows_com::S_FALSE, windows_com::dll_can_unload_now)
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
    static COM_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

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
