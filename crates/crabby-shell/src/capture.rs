//! Screenshot capture: full-screen and active-window, Linux-first.
//!
//! Backends, in `auto` order:
//! - Wayland (`WAYLAND_DISPLAY` set): xdg-desktop-portal
//!   `org.freedesktop.portal.Screenshot` over the session bus
//!   (pure-Rust D-Bus). The compositor/portal owns consent and the
//!   actual grab; we subscribe to the Request `Response` signal
//!   before calling, then copy the returned file URI into the
//!   screenshot directory. Window mode asks the portal for its
//!   interactive picker (window/area choice is the portal's UI).
//! - X11 (`DISPLAY` set): direct libX11 FFI `XGetImage` on the
//!   root window (full) or `_NET_ACTIVE_WINDOW` (window), pixels
//!   converted through the image's channel masks, saved with the
//!   shell's own PNG encoder.
//! - Neither: an honest error. The shell UI falls back to saving
//!   its own framebuffer and labels it as such.
//!
//! `CRABBY_SCREENSHOT_BACKEND=portal|x11|auto` forces a backend.

use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureMode {
    FullScreen,
    ActiveWindow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Portal,
    X11,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CaptureOutcome {
    pub path: PathBuf,
    pub backend: Backend,
    pub width: u32,
    pub height: u32,
}

pub fn select_backend(
    forced: Option<&str>,
    wayland_display: Option<&str>,
    display: Option<&str>,
) -> Result<Backend, String> {
    match forced.map(str::trim) {
        Some("portal") => Ok(Backend::Portal),
        Some("x11") => Ok(Backend::X11),
        Some("auto") | Some("") | None => {
            if wayland_display.is_some_and(|s| !s.is_empty()) {
                Ok(Backend::Portal)
            } else if display.is_some_and(|s| !s.is_empty()) {
                Ok(Backend::X11)
            } else {
                Err("no WAYLAND_DISPLAY or DISPLAY; cannot capture the screen".into())
            }
        }
        Some(other) => Err(format!(
            "unknown CRABBY_SCREENSHOT_BACKEND={other:?} (portal|x11|auto)",
            other = crate::core::bounded_echo(&other)
        )),
    }
}

fn env_backend() -> Result<Backend, String> {
    select_backend(
        std::env::var("CRABBY_SCREENSHOT_BACKEND").ok().as_deref(),
        std::env::var("WAYLAND_DISPLAY").ok().as_deref(),
        std::env::var("DISPLAY").ok().as_deref(),
    )
}

/// Capture and save into `dir` (created if needed), never
/// overwriting an existing screenshot.
pub fn capture_to_file(
    mode: CaptureMode,
    dir: &Path,
    unix_secs: i64,
    offset_secs: i64,
) -> Result<CaptureOutcome, String> {
    match env_backend()? {
        Backend::Portal => portal_capture(mode, dir, unix_secs, offset_secs),
        Backend::X11 => x11_capture(mode, dir, unix_secs, offset_secs),
    }
}

// ----- pure pixel helpers (unit-tested) -----

fn channel(pixel: u32, mask: u32) -> u8 {
    if mask == 0 {
        return 0;
    }
    let shift = mask.trailing_zeros();
    let max = mask >> shift;
    let v = (pixel & mask) >> shift;
    if max == 0 {
        0
    } else {
        ((v as u64 * 255 + max as u64 / 2) / max as u64) as u8
    }
}

/// Convert raw XImage-style pixels (32bpp, or 24bpp packed in
/// `bytes_per_line` rows) to ARGB `0xAARRGGBB` via channel masks.
pub fn convert_pixels(
    data: &[u8],
    width: u32,
    height: u32,
    bytes_per_line: usize,
    bits_per_pixel: u32,
    masks: (u32, u32, u32),
    little_endian: bool,
) -> Vec<u32> {
    // Hostile geometry (broken/hostile X server, direct
    // caller): absurd dimensions, an unsupported depth, a
    // stride that cannot hold one row, or a buffer too short
    // for the claimed image are corrupt — return empty
    // rather than panicking on shift/offset arithmetic,
    // reserving width*height up front, or fabricating black
    // pixels for missing data. 16384x16384 is far beyond any
    // real framebuffer this converts.
    const MAX_PIXELS: u64 = 16384 * 16384;
    let pixels = u64::from(width) * u64::from(height);
    if pixels > MAX_PIXELS || !matches!(bits_per_pixel, 8 | 16 | 24 | 32) {
        return Vec::new();
    }
    let bytes_pp = (bits_per_pixel / 8).max(1) as usize;
    let row_bytes = (width as usize).checked_mul(bytes_pp);
    let needed = match (row_bytes, height) {
        (Some(row), h) if h > 0 && bytes_per_line >= row => (h as usize - 1)
            .checked_mul(bytes_per_line)
            .and_then(|n| n.checked_add(row)),
        (Some(_), 0) => Some(0),
        _ => None,
    };
    if needed.map_or(true, |n| data.len() < n) {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(pixels as usize);
    for y in 0..height as usize {
        for x in 0..width as usize {
            let off = y * bytes_per_line + x * bytes_pp;
            let mut raw: u32 = 0;
            for i in 0..bytes_pp.min(4) {
                let b = data.get(off + i).copied().unwrap_or(0) as u32;
                if little_endian {
                    raw |= b << (8 * i);
                } else {
                    raw |= b << (8 * (bytes_pp - 1 - i));
                }
            }
            let (r, g, b) = (
                channel(raw, masks.0),
                channel(raw, masks.1),
                channel(raw, masks.2),
            );
            // Alpha: whatever bits remain above depth-24 images is
            // padding (often 0); only trust it at 32bpp when the
            // top byte is non-zero somewhere is unknowable per
            // pixel, so screenshots are opaque by definition.
            out.push(0xff00_0000 | (r as u32) << 16 | (g as u32) << 8 | b as u32);
        }
    }
    out
}

/// Crop ARGB pixels to a region, clamped to the image.
pub fn crop_pixels(
    pixels: &[u32],
    width: u32,
    height: u32,
    x: u32,
    y: u32,
    w: u32,
    h: u32,
) -> (Vec<u32>, u32, u32) {
    // A slice shorter than width*height is corrupt input,
    // not a smaller image: slicing rows out of it panicked.
    if (pixels.len() as u64) < u64::from(width) * u64::from(height) {
        return (Vec::new(), 0, 0);
    }
    let x = x.min(width);
    let y = y.min(height);
    let w = w.min(width - x);
    let h = h.min(height - y);
    let Some(capacity) = (w as usize).checked_mul(h as usize) else {
        return (Vec::new(), 0, 0);
    };
    let mut out = Vec::with_capacity(capacity);
    for row in y..y + h {
        let start = (u64::from(row) * u64::from(width) + u64::from(x)) as usize;
        out.extend_from_slice(&pixels[start..start + w as usize]);
    }
    (out, w, h)
}

/// Decode a `file://` URI (percent-decoding, optional localhost).
pub fn file_uri_to_path(uri: &str) -> Option<PathBuf> {
    let rest = uri.strip_prefix("file://")?;
    let rest = rest.strip_prefix("localhost").unwrap_or(rest);
    // Only the empty/localhost authority, no query/fragment:
    // those are not part of a filesystem path and must not be
    // silently folded into a filename.
    if !rest.starts_with('/') || rest.contains(['?', '#']) {
        return None;
    }
    let mut bytes = Vec::with_capacity(rest.len());
    let mut it = rest.bytes();
    while let Some(b) = it.next() {
        if b == b'%' {
            let hi = it.next()?;
            let lo = it.next()?;
            let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
            bytes.push(hex(hi)? << 4 | hex(lo)?);
        } else {
            bytes.push(b);
        }
    }
    if bytes.contains(&0) {
        return None;
    }
    // Percent-encoded traversal (%2e%2e, %2f..) must not
    // decode into a path that escapes where it points.
    if bytes
        .split(|b| *b == b'/')
        .any(|seg| seg == b".." || seg == b".")
    {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Some(PathBuf::from(std::ffi::OsString::from_vec(bytes)))
    }
    #[cfg(not(unix))]
    {
        String::from_utf8(bytes).ok().map(PathBuf::from)
    }
}

/// Portal request handle path for a unique bus name + token:
/// `/org/freedesktop/portal/request/<sender>/<token>` where the
/// sender has `:` stripped and `.` replaced by `_`.
pub fn portal_handle_path(unique_name: &str, token: &str) -> String {
    // Both segments are interpolated into an object path and
    // an AddMatch rule string: keep only the D-Bus element
    // alphabet so a hostile sender/token cannot inject extra
    // path segments or match-rule fragments.
    let clean = |s: &str| -> String {
        s.chars()
            .take(128)
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    };
    let sender = clean(unique_name.trim_start_matches(':'));
    let token = clean(token);
    // Empty elements are not valid object-path segments.
    let sender = if sender.is_empty() {
        "_".into()
    } else {
        sender
    };
    let token = if token.is_empty() { "_".into() } else { token };
    format!("/org/freedesktop/portal/request/{sender}/{token}")
}

fn unique_dest(dir: &Path, unix_secs: i64, offset_secs: i64, ext: &str) -> PathBuf {
    let name = crate::screenshot_filename(unix_secs, offset_secs);
    let stem = name.trim_end_matches(".png");
    // Never return an existing path (proof22): the old
    // overflow fallback was returned unchecked and the
    // copy overwrote it. Keep searching suffixes, then
    // pid-qualified overflow names.
    for n in 0..100_000 {
        let p = if n == 0 {
            dir.join(format!("{stem}.{ext}"))
        } else {
            dir.join(format!("{stem}-{n}.{ext}"))
        };
        // symlink_metadata, not exists (proof24): a dangling
        // symlink is occupied; returning it would make the
        // copy follow the link.
        if p.symlink_metadata().is_err() {
            return p;
        }
    }
    for n in 0..100_000 {
        let p = dir.join(format!("{stem}-overflow-{}-{n}.{ext}", std::process::id()));
        if p.symlink_metadata().is_err() {
            return p;
        }
    }
    dir.join(format!(
        "{stem}-overflow-{}-final.{ext}",
        std::process::id()
    ))
}

/// Parse a portal Request `Response` body `(response, results)`:
/// 0 = success with a `uri` result, 1 = user cancelled, anything
/// else = portal failure. Pure, so cancellation/error shapes are
/// unit-tested without a bus. The URI is *not* trusted here;
/// [`validate_portal_image`] gates what gets copied.
#[cfg(unix)]
pub fn parse_portal_response(values: &[platform::dbus::Value]) -> Result<String, String> {
    use platform::dbus::Value;
    let response = match values.first() {
        Some(Value::UInt32(r)) => *r,
        _ => return Err("portal Response missing response code".into()),
    };
    if response == 1 {
        return Err("screenshot cancelled in the portal picker".into());
    }
    if response != 0 {
        return Err(format!("portal screenshot failed (response {response})"));
    }
    // Exact (u, a{sv}) shape; a duplicate "uri" key is
    // ambiguous (which file did the portal mean?) and extra
    // trailing values are not this signal.
    if values.len() != 2 {
        return Err("portal Response body is not (response, results); no uri".into());
    }
    let items = match values.get(1) {
        Some(Value::Array { items, .. }) => items,
        _ => return Err("portal Response carried no uri".to_string()),
    };
    let mut uri: Option<String> = None;
    let mut seen_uri_key = false;
    for item in items {
        if let Value::DictEntry(k, v) = item {
            if matches!(&**k, Value::String(s) if s == "uri") {
                // Duplicate is about the key, not a successfully
                // parsed value: a malformed first uri still
                // claims the key (proof25), so malformed-first +
                // valid-second is still two uri keys.
                if seen_uri_key {
                    return Err("portal Response carried duplicate uri".into());
                }
                seen_uri_key = true;
                if let Value::Variant { value, .. } = &**v {
                    if let Value::String(s) = &**value {
                        uri = Some(s.clone());
                    }
                }
            }
        }
    }
    uri.ok_or_else(|| "portal Response carried no uri".to_string())
}

/// Gate the file a portal hands back before copying it into the
/// screenshot directory: it must be a regular file with an image
/// extension and a plausible size. A buggy/hostile portal must
/// not turn "take a screenshot" into "copy ~/.ssh/id_rsa into
/// Pictures" — extension alone is not proof of content, so the
/// copy also keeps the portal's extension instead of relabelling
/// arbitrary bytes as `.png`.
pub fn validate_portal_image(src: &Path) -> Result<String, String> {
    let ext = src
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .ok_or_else(|| {
            format!(
                "portal file {:?} has no extension",
                crate::core::bounded_echo(src.to_string_lossy())
            )
        })?;
    if !matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "webp") {
        return Err(format!(
            "portal returned a non-image file (extension {ext:?}); refusing to copy {:?}",
            crate::core::bounded_echo(src.to_string_lossy()),
            ext = crate::core::bounded_echo(&ext)
        ));
    }
    // symlink_metadata, not metadata: a portal-returned
    // shot.png -> ~/.ssh/id_rsa must refuse, not copy the
    // target into Pictures under an image extension.
    let meta = std::fs::symlink_metadata(src).map_err(|e| {
        format!(
            "portal file {:?} unreadable: {e}",
            crate::core::bounded_echo(src.to_string_lossy())
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "portal path {:?} is a symlink; refusing to copy its target",
            crate::core::bounded_echo(src.to_string_lossy())
        ));
    }
    if !meta.is_file() {
        return Err(format!(
            "portal path {:?} is not a regular file",
            crate::core::bounded_echo(src.to_string_lossy())
        ));
    }
    const MAX_PORTAL_BYTES: u64 = 64 * 1024 * 1024;
    if meta.len() == 0 || meta.len() > MAX_PORTAL_BYTES {
        return Err(format!(
            "portal file {:?} has implausible size {} bytes",
            crate::core::bounded_echo(src.to_string_lossy()),
            meta.len()
        ));
    }
    // Extension is not proof of content: the magic bytes must
    // match the claimed format, so a secret renamed .png (or
    // JPEG bytes mislabelled .png) is refused, not copied
    // into Pictures. Shared no-follow non-blocking
    // regular-only open, so a swap after the stat cannot
    // redirect or stall the check.
    let mut head = [0u8; 12];
    let read = crate::core::open_regular_nonblocking(src, false)
        .and_then(|mut f| {
            use std::io::Read;
            let mut n = 0;
            while n < head.len() {
                match f.read(&mut head[n..])? {
                    0 => break,
                    m => n += m,
                }
            }
            Ok(n)
        })
        .map_err(|e| {
            format!(
                "portal file {:?} unreadable: {e}",
                crate::core::bounded_echo(src.to_string_lossy())
            )
        })?;
    let magic_ok = match ext.as_str() {
        "png" => read >= 8 && &head[..8] == b"\x89PNG\r\n\x1a\n",
        "jpg" | "jpeg" => read >= 3 && head[..3] == [0xff, 0xd8, 0xff],
        "webp" => read >= 12 && &head[..4] == b"RIFF" && &head[8..12] == b"WEBP",
        _ => false,
    };
    if !magic_ok {
        return Err(format!(
            "portal file {:?} content does not match extension {ext:?}; refusing to copy",
            crate::core::bounded_echo(src.to_string_lossy()),
            ext = crate::core::bounded_echo(&ext)
        ));
    }
    Ok(ext)
}

// ----- xdg-desktop-portal backend -----

#[cfg(unix)]
fn portal_capture(
    mode: CaptureMode,
    dir: &Path,
    unix_secs: i64,
    offset_secs: i64,
) -> Result<CaptureOutcome, String> {
    use platform::dbus::{MessageType, Value};
    use platform::dbus_client::{session_bus_addresses, Connection};
    use std::time::{Duration, Instant};

    let addresses = session_bus_addresses().map_err(|e| e.to_string())?;
    let mut conn =
        Connection::connect_any(&addresses).map_err(|e| format!("portal: no session bus ({e})"))?;
    let token = format!("crabby_{}_{}", std::process::id(), unix_secs.unsigned_abs());
    let handle = portal_handle_path(conn.unique_name(), &token);
    // Subscribe before calling so the Response cannot race past us.
    conn.add_match(&format!(
        "type='signal',interface='org.freedesktop.portal.Request',member='Response',path='{handle}'"
    ))
    .map_err(|e| format!("portal AddMatch failed: {e}"))?;
    let interactive = mode == CaptureMode::ActiveWindow;
    let options = Value::dict(
        "s",
        "v",
        vec![
            (
                Value::String("handle_token".into()),
                Value::variant(Value::String(token)).map_err(|e| e.to_string())?,
            ),
            (
                Value::String("interactive".into()),
                Value::variant(Value::Bool(interactive)).map_err(|e| e.to_string())?,
            ),
            (
                Value::String("modal".into()),
                Value::variant(Value::Bool(true)).map_err(|e| e.to_string())?,
            ),
        ],
    );
    let reply = conn
        .call_timeout(
            Some("org.freedesktop.portal.Desktop"),
            "/org/freedesktop/portal/desktop",
            Some("org.freedesktop.portal.Screenshot"),
            "Screenshot",
            &[Value::String(String::new()), options],
            Duration::from_secs(10),
        )
        .map_err(|e| format!("portal Screenshot call failed: {e}"))?;
    let actual_handle = match reply.first() {
        Some(Value::ObjectPath(p)) => p.clone(),
        _ => handle.clone(),
    };
    if actual_handle != handle {
        let _ = conn.add_match(&format!(
            "type='signal',interface='org.freedesktop.portal.Request',member='Response',path='{actual_handle}'"
        ));
    }
    let deadline = Instant::now() + Duration::from_secs(if interactive { 180 } else { 30 });
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("portal screenshot timed out waiting for Response".into());
        }
        let msg = conn
            .recv_message(remaining.min(Duration::from_secs(5)))
            .map_err(|e| format!("portal Response wait failed: {e}"))?;
        let Some(msg) = msg else { continue };
        if msg.message_type != MessageType::Signal
            || msg.fields.member.as_deref() != Some("Response")
            || msg.fields.path.as_deref() != Some(actual_handle.as_str())
        {
            continue;
        }
        let values = msg.body_values().map_err(|e| e.to_string())?;
        let uri = parse_portal_response(&values)?;
        let src = file_uri_to_path(&uri).ok_or_else(|| {
            format!(
                "portal returned non-file uri {uri:?}",
                uri = crate::core::bounded_echo(&uri)
            )
        })?;
        let ext = validate_portal_image(&src)?;
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let dest = unique_dest(dir, unix_secs, offset_secs, &ext);
        std::fs::copy(&src, &dest).map_err(|e| {
            format!(
                "copy {:?} -> {:?}: {e}",
                crate::core::bounded_echo(src.to_string_lossy()),
                crate::core::bounded_echo(dest.to_string_lossy())
            )
        })?;
        let (w, h) = png_dimensions(&dest).unwrap_or((0, 0));
        return Ok(CaptureOutcome {
            path: dest,
            backend: Backend::Portal,
            width: w,
            height: h,
        });
    }
}
#[cfg(not(unix))]
fn portal_capture(
    _mode: CaptureMode,
    _dir: &Path,
    _unix_secs: i64,
    _offset_secs: i64,
) -> Result<CaptureOutcome, String> {
    Err("portal screenshot is Linux/Unix only".into())
}

/// Width/height from a PNG IHDR, if the file is a PNG.
pub fn png_dimensions(path: &Path) -> Option<(u32, u32)> {
    let mut buf = [0u8; 24];
    use std::io::Read;
    crate::core::open_regular_nonblocking(path, true)
        .ok()?
        .read_exact(&mut buf)
        .ok()?;
    // IHDR chunk length is exactly 13 and dimensions are
    // non-zero (and within PNG's 2^31-1 bound); anything else
    // is not a PNG header, not a 0-sized screenshot.
    if &buf[..8] != b"\x89PNG\r\n\x1a\n"
        || &buf[12..16] != b"IHDR"
        || u32::from_be_bytes(buf[8..12].try_into().ok()?) != 13
    {
        return None;
    }
    let w = u32::from_be_bytes(buf[16..20].try_into().ok()?);
    let h = u32::from_be_bytes(buf[20..24].try_into().ok()?);
    if w == 0 || h == 0 || w > 0x7fff_ffff || h > 0x7fff_ffff {
        return None;
    }
    Some((w, h))
}

// ----- X11 backend (direct libX11 FFI, like platform::x11) -----

#[cfg(target_os = "linux")]
fn x11_capture(
    mode: CaptureMode,
    dir: &Path,
    unix_secs: i64,
    offset_secs: i64,
) -> Result<CaptureOutcome, String> {
    use std::ffi::{c_char, c_int, c_ulong, c_void, CString};
    use std::ptr;

    type Display = c_void;
    type XID = c_ulong;
    #[repr(C)]
    struct XImage {
        width: c_int,
        height: c_int,
        xoffset: c_int,
        format: c_int,
        data: *mut c_char,
        byte_order: c_int, // 0 = LSBFirst
        bitmap_unit: c_int,
        bitmap_bit_order: c_int,
        bitmap_pad: c_int,
        depth: c_int,
        bytes_per_line: c_int,
        bits_per_pixel: c_int,
        red_mask: c_ulong,
        green_mask: c_ulong,
        blue_mask: c_ulong,
        // obdata + f.* function table follow; never touched here,
        // XDestroyImage owns teardown.
    }
    extern "C" {
        fn XOpenDisplay(name: *const c_char) -> *mut Display;
        fn XCloseDisplay(dpy: *mut Display) -> c_int;
        fn XDefaultScreen(dpy: *mut Display) -> c_int;
        fn XRootWindow(dpy: *mut Display, screen: c_int) -> XID;
        fn XInternAtom(dpy: *mut Display, name: *const c_char, only_if_exists: c_int) -> XID;
        fn XGetWindowProperty(
            dpy: *mut Display,
            w: XID,
            property: XID,
            offset: i64,
            length: i64,
            delete: c_int,
            req_type: XID,
            actual_type: *mut XID,
            actual_format: *mut c_int,
            nitems: *mut c_ulong,
            bytes_after: *mut c_ulong,
            prop: *mut *mut u8,
        ) -> c_int;
        fn XGetGeometry(
            dpy: *mut Display,
            drawable: XID,
            root: *mut XID,
            x: *mut c_int,
            y: *mut c_int,
            width: *mut u32,
            height: *mut u32,
            border: *mut u32,
            depth: *mut u32,
        ) -> c_int;
        fn XGetImage(
            dpy: *mut Display,
            drawable: XID,
            x: c_int,
            y: c_int,
            width: u32,
            height: u32,
            plane_mask: c_ulong,
            format: c_int,
        ) -> *mut XImage;
        fn XDestroyImage(image: *mut XImage) -> c_int;
        fn XFree(data: *mut c_void) -> c_int;
        fn XSync(dpy: *mut Display, discard: c_int) -> c_int;
    }
    const Z_PIXMAP: c_int = 2;
    const ANY_PROPERTY_TYPE: XID = 0;

    unsafe {
        let dpy = XOpenDisplay(ptr::null());
        if dpy.is_null() {
            return Err("XOpenDisplay failed (DISPLAY unset or unreachable)".into());
        }
        let result = (|| -> Result<CaptureOutcome, String> {
            let screen = XDefaultScreen(dpy);
            let root = XRootWindow(dpy, screen);
            let target = match mode {
                CaptureMode::FullScreen => root,
                CaptureMode::ActiveWindow => {
                    let name = CString::new("_NET_ACTIVE_WINDOW").unwrap();
                    let atom = XInternAtom(dpy, name.as_ptr(), 1);
                    if atom == 0 {
                        return Err("no _NET_ACTIVE_WINDOW (no EWMH window manager)".into());
                    }
                    let (mut actual_type, mut actual_format) = (0 as XID, 0 as c_int);
                    let (mut nitems, mut bytes_after) = (0 as c_ulong, 0 as c_ulong);
                    let mut prop: *mut u8 = ptr::null_mut();
                    let status = XGetWindowProperty(
                        dpy,
                        root,
                        atom,
                        0,
                        1,
                        0,
                        ANY_PROPERTY_TYPE,
                        &mut actual_type,
                        &mut actual_format,
                        &mut nitems,
                        &mut bytes_after,
                        &mut prop,
                    );
                    if status != 0 || prop.is_null() || nitems < 1 {
                        if !prop.is_null() {
                            XFree(prop as *mut c_void);
                        }
                        return Err("no active window reported by the window manager".into());
                    }
                    // Format-32 properties come back as longs.
                    let win = *(prop as *const c_ulong) as XID;
                    XFree(prop as *mut c_void);
                    if win == 0 || win == root {
                        return Err("active window is the desktop itself".into());
                    }
                    win
                }
            };
            let (mut groot, mut gx, mut gy) = (0 as XID, 0 as c_int, 0 as c_int);
            let (mut gw, mut gh, mut border, mut depth) = (0u32, 0u32, 0u32, 0u32);
            if XGetGeometry(
                dpy,
                target,
                &mut groot,
                &mut gx,
                &mut gy,
                &mut gw,
                &mut gh,
                &mut border,
                &mut depth,
            ) == 0
                || gw == 0
                || gh == 0
            {
                return Err("XGetGeometry failed for capture target".into());
            }
            // Cap absurd geometry (broken WM / hostile server).
            if gw > 16384 || gh > 16384 {
                return Err(format!("capture geometry {gw}x{gh} is implausible"));
            }
            XSync(dpy, 0);
            let image = XGetImage(dpy, target, 0, 0, gw, gh, c_ulong::MAX, Z_PIXMAP);
            if image.is_null() {
                return Err("XGetImage failed (window gone or not viewable?)".into());
            }
            let img = &*image;
            let (w, h) = (img.width.max(0) as u32, img.height.max(0) as u32);
            let data_len = (img.bytes_per_line.max(0) as usize) * (h as usize);
            let data = std::slice::from_raw_parts(img.data as *const u8, data_len);
            let pixels = convert_pixels(
                data,
                w,
                h,
                img.bytes_per_line.max(0) as usize,
                img.bits_per_pixel.max(0) as u32,
                (
                    img.red_mask as u32,
                    img.green_mask as u32,
                    img.blue_mask as u32,
                ),
                img.byte_order == 0,
            );
            XDestroyImage(image);
            let path = crate::save_screenshot_png(dir, w, h, &pixels, unix_secs, offset_secs)
                .map_err(|e| format!("save screenshot: {e}"))?;
            Ok(CaptureOutcome {
                path,
                backend: Backend::X11,
                width: w,
                height: h,
            })
        })();
        XCloseDisplay(dpy);
        result
    }
}
#[cfg(not(target_os = "linux"))]
fn x11_capture(
    _mode: CaptureMode,
    _dir: &Path,
    _unix_secs: i64,
    _offset_secs: i64,
) -> Result<CaptureOutcome, String> {
    Err("X11 screenshot is Linux only".into())
}

// ------------------------------------------------------------------
// Capture planning, error classification, session digest
// ------------------------------------------------------------------

/// Longest forced-backend string the planner will even look
pub const MAX_FORCED_BACKEND_CHARS: usize = 32;

/// Most outcomes one session digest scans. A longer history
pub const MAX_DIGEST_OUTCOMES: usize = 64;

/// Pixel total a digest reports, saturated: forged
const MAX_DIGEST_PIXELS: u64 = 1_000_000_000_000;

/// One step of a planned capture, in execution order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureStep {
    SelectBackend,
    RequestConsent,
    GrabPixels,
    ValidatePortalImage,
    EncodePng,
    SaveUnique,
}

/// Why a capture plan refuses before touching a backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureRefusal {
    ForgedBackendOverride,
    UnknownBackendOverride,
    NoDisplay,
}

/// A capture decided ahead of execution: which backend, the
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturePlan {
    pub mode: CaptureMode,
    pub backend: Option<Backend>,
    pub steps: Vec<CaptureStep>,
    pub refusal: Option<CaptureRefusal>,
}

impl CapturePlan {
    pub fn is_runnable(&self) -> bool {
        self.backend.is_some() && self.refusal.is_none()
    }

    pub fn needs_consent(&self) -> bool {
        self.steps.contains(&CaptureStep::RequestConsent)
    }
}

/// Plan a capture from the same inputs `select_backend`
pub fn plan_capture(
    mode: CaptureMode,
    forced: Option<&str>,
    wayland_display: Option<&str>,
    display: Option<&str>,
) -> CapturePlan {
    let refused = |refusal| CapturePlan {
        mode,
        backend: None,
        steps: vec![CaptureStep::SelectBackend],
        refusal: Some(refusal),
    };
    if let Some(forced) = forced {
        // Bounded scan: stop counting just past the cap so a
        // megabyte-long override costs O(cap), not O(input).
        if forced.chars().take(MAX_FORCED_BACKEND_CHARS + 1).count() > MAX_FORCED_BACKEND_CHARS
            || forced
                .chars()
                .take(MAX_FORCED_BACKEND_CHARS)
                .any(|c| c.is_control())
        {
            return refused(CaptureRefusal::ForgedBackendOverride);
        }
    }
    match select_backend(forced, wayland_display, display) {
        Ok(backend) => {
            let steps = match backend {
                Backend::Portal => vec![
                    CaptureStep::SelectBackend,
                    CaptureStep::RequestConsent,
                    CaptureStep::GrabPixels,
                    CaptureStep::ValidatePortalImage,
                    CaptureStep::SaveUnique,
                ],
                Backend::X11 => vec![
                    CaptureStep::SelectBackend,
                    CaptureStep::GrabPixels,
                    CaptureStep::EncodePng,
                    CaptureStep::SaveUnique,
                ],
            };
            CapturePlan {
                mode,
                backend: Some(backend),
                steps,
                refusal: None,
            }
        }
        Err(_) => {
            // Classify by shape, not by parsing our own error
            // text back: a non-empty override that is not a
            // known backend is the unknown-override case.
            let known = matches!(
                forced.map(str::trim),
                None | Some("") | Some("auto") | Some("portal") | Some("x11")
            );
            refused(if known {
                CaptureRefusal::NoDisplay
            } else {
                CaptureRefusal::UnknownBackendOverride
            })
        }
    }
}

/// Coarse class of a capture failure, for retry/announce
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureErrorClass {
    Cancelled,
    NoDisplay,
    PortalFailed,
    ValidationRefused,
    Unknown,
}

/// Bounded prefix scanned for classification markers.
const MAX_ERROR_SCAN_CHARS: usize = 512;

pub fn classify_capture_error(error: &str) -> CaptureErrorClass {
    // Lowercase only the bounded prefix; markers are ASCII.
    let prefix: String = error
        .chars()
        .take(MAX_ERROR_SCAN_CHARS)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let has = |marker: &str| prefix.contains(marker);
    if has("cancel") {
        CaptureErrorClass::Cancelled
    } else if has("cannot capture") || has("no wayland_display") {
        CaptureErrorClass::NoDisplay
    } else if has("symlink")
        || has("non-image")
        || has("does not match")
        || has("implausible size")
        || has("not a regular file")
    {
        CaptureErrorClass::ValidationRefused
    } else if has("portal") {
        CaptureErrorClass::PortalFailed
    } else {
        CaptureErrorClass::Unknown
    }
}

/// What to do after a capture failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureRetryAction {
    RetrySameBackend,
    FallbackToFramebuffer,
    Stop,
}

/// Retry judgement from error class and attempts already
pub fn capture_retry_plan(class: CaptureErrorClass, attempts: u32) -> CaptureRetryAction {
    match class {
        CaptureErrorClass::Cancelled | CaptureErrorClass::ValidationRefused => {
            CaptureRetryAction::Stop
        }
        CaptureErrorClass::NoDisplay => CaptureRetryAction::FallbackToFramebuffer,
        CaptureErrorClass::PortalFailed | CaptureErrorClass::Unknown => {
            if attempts.min(8) < 2 {
                CaptureRetryAction::RetrySameBackend
            } else {
                CaptureRetryAction::FallbackToFramebuffer
            }
        }
    }
}

/// Text-free digest of a run of captures: counts by backend
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CaptureSessionDigest {
    pub scanned: usize,
    pub truncated: bool,
    pub portal: usize,
    pub x11: usize,
    pub png: usize,
    pub jpeg: usize,
    pub webp: usize,
    pub other_extension: usize,
    pub no_extension: usize,
    pub zero_dimension: usize,
    pub total_pixels: u64,
    pub largest_pixels: u64,
}

pub fn capture_session_digest(outcomes: &[CaptureOutcome]) -> CaptureSessionDigest {
    let mut digest = CaptureSessionDigest {
        truncated: outcomes.len() > MAX_DIGEST_OUTCOMES,
        ..Default::default()
    };
    for outcome in outcomes.iter().take(MAX_DIGEST_OUTCOMES) {
        digest.scanned += 1;
        match outcome.backend {
            Backend::Portal => digest.portal += 1,
            Backend::X11 => digest.x11 += 1,
        }
        // Extension class only, lowercased from a bounded
        // slice of the extension; the path itself is dropped.
        match outcome.path.extension().and_then(|e| e.to_str()) {
            None => digest.no_extension += 1,
            Some(ext) => {
                let ext: String = ext
                    .chars()
                    .take(8)
                    .map(|c| c.to_ascii_lowercase())
                    .collect();
                match ext.as_str() {
                    "png" => digest.png += 1,
                    "jpg" | "jpeg" => digest.jpeg += 1,
                    "webp" => digest.webp += 1,
                    _ => digest.other_extension += 1,
                }
            }
        }
        if outcome.width == 0 || outcome.height == 0 {
            digest.zero_dimension += 1;
        }
        let pixels = u64::from(outcome.width)
            .saturating_mul(u64::from(outcome.height))
            .min(MAX_DIGEST_PIXELS);
        digest.total_pixels = digest
            .total_pixels
            .saturating_add(pixels)
            .min(MAX_DIGEST_PIXELS);
        digest.largest_pixels = digest.largest_pixels.max(pixels);
    }
    digest
}

#[cfg(test)]
mod shell_scope_capture_tests {
    use super::*;

    #[test]
    fn shell_scope_plan_portal_and_x11_steps() {
        let portal = plan_capture(CaptureMode::ActiveWindow, None, Some("wayland-1"), None);
        assert!(portal.is_runnable());
        assert_eq!(portal.backend, Some(Backend::Portal));
        assert!(portal.needs_consent());
        assert!(portal.steps.contains(&CaptureStep::ValidatePortalImage));
        let x11 = plan_capture(
            CaptureMode::FullScreen,
            Some("x11"),
            Some("wayland-1"),
            None,
        );
        assert_eq!(x11.backend, Some(Backend::X11));
        assert!(!x11.needs_consent());
        assert!(x11.steps.contains(&CaptureStep::EncodePng));
    }

    #[test]
    fn shell_scope_plan_refuses_forged_override_without_echo() {
        let forged = "x".repeat(100_000);
        let plan = plan_capture(CaptureMode::FullScreen, Some(&forged), None, Some(":0"));
        assert_eq!(plan.refusal, Some(CaptureRefusal::ForgedBackendOverride));
        assert!(!plan.is_runnable());
        let control = plan_capture(
            CaptureMode::FullScreen,
            Some("portal\nrm"),
            None,
            Some(":0"),
        );
        assert_eq!(control.refusal, Some(CaptureRefusal::ForgedBackendOverride));
        let unknown = plan_capture(CaptureMode::FullScreen, Some("kwin"), None, Some(":0"));
        assert_eq!(
            unknown.refusal,
            Some(CaptureRefusal::UnknownBackendOverride)
        );
        let none = plan_capture(CaptureMode::FullScreen, None, None, None);
        assert_eq!(none.refusal, Some(CaptureRefusal::NoDisplay));
    }

    #[test]
    fn shell_scope_error_class_and_retry_never_reprompt_cancel() {
        assert_eq!(
            classify_capture_error("screenshot cancelled in the portal picker"),
            CaptureErrorClass::Cancelled
        );
        assert_eq!(
            capture_retry_plan(CaptureErrorClass::Cancelled, 0),
            CaptureRetryAction::Stop
        );
        assert_eq!(
            classify_capture_error("portal path is a symlink; refusing"),
            CaptureErrorClass::ValidationRefused
        );
        assert_eq!(
            capture_retry_plan(CaptureErrorClass::PortalFailed, 1),
            CaptureRetryAction::RetrySameBackend
        );
        assert_eq!(
            capture_retry_plan(CaptureErrorClass::PortalFailed, u32::MAX),
            CaptureRetryAction::FallbackToFramebuffer
        );
        // Markers past the bounded prefix are not scanned.
        let buried = format!("{}cancelled", "a".repeat(10_000));
        assert_eq!(classify_capture_error(&buried), CaptureErrorClass::Unknown);
    }

    #[test]
    fn shell_scope_session_digest_counts_without_paths() {
        let outcomes = vec![
            CaptureOutcome {
                path: PathBuf::from("/home/someone/Pictures/secret-name.png"),
                backend: Backend::Portal,
                width: 100,
                height: 50,
            },
            CaptureOutcome {
                path: PathBuf::from("/tmp/shot.JPG"),
                backend: Backend::X11,
                width: 0,
                height: 50,
            },
            CaptureOutcome {
                path: PathBuf::from("/tmp/shot"),
                backend: Backend::X11,
                width: u32::MAX,
                height: u32::MAX,
            },
        ];
        let digest = capture_session_digest(&outcomes);
        assert_eq!(digest.scanned, 3);
        assert_eq!(digest.portal, 1);
        assert_eq!(digest.png, 1);
        assert_eq!(digest.jpeg, 1);
        assert_eq!(digest.no_extension, 1);
        assert_eq!(digest.zero_dimension, 1);
        assert!(digest.total_pixels <= MAX_DIGEST_PIXELS);
        assert_eq!(digest.other_extension, 0);
        let many: Vec<CaptureOutcome> = (0..200).map(|_| outcomes[0].clone()).collect();
        let capped = capture_session_digest(&many);
        assert_eq!(capped.scanned, MAX_DIGEST_OUTCOMES);
        assert!(capped.truncated);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_selection() {
        assert_eq!(
            select_backend(None, Some("wayland-1"), Some(":0")).unwrap(),
            Backend::Portal
        );
        assert_eq!(
            select_backend(None, None, Some(":0")).unwrap(),
            Backend::X11
        );
        assert_eq!(
            select_backend(Some("x11"), Some("w"), None).unwrap(),
            Backend::X11
        );
        assert!(select_backend(None, None, None).is_err());
        assert!(select_backend(Some("grim"), None, Some(":0")).is_err());
    }

    #[test]
    fn pixel_conversion_masks_and_crop() {
        // 2x1, 32bpp BGRA byte order in memory (little-endian
        // 0x00RRGGBB with r=0xff0000 g=0xff00 b=0xff).
        let data: Vec<u8> = vec![0x33, 0x22, 0x11, 0x00, 0xff, 0x00, 0x00, 0x00];
        let px = convert_pixels(&data, 2, 1, 8, 32, (0xff0000, 0xff00, 0xff), true);
        assert_eq!(px, vec![0xff11_2233, 0xff00_00ff]);
        // 16bpp RGB565.
        let v: u16 = (31 << 11) | (63 << 5) | 31;
        let px = convert_pixels(
            &v.to_le_bytes(),
            1,
            1,
            2,
            16,
            (0xf800, 0x07e0, 0x001f),
            true,
        );
        assert_eq!(px, vec![0xffff_ffff]);
        let (c, w, h) = crop_pixels(&[1, 2, 3, 4, 5, 6], 3, 2, 1, 0, 99, 1);
        assert_eq!((c, w, h), (vec![2, 3], 2, 1));
    }

    #[test]
    fn uri_and_handle_path() {
        assert_eq!(
            file_uri_to_path("file:///tmp/my%20shot.png").unwrap(),
            PathBuf::from("/tmp/my shot.png")
        );
        assert_eq!(
            file_uri_to_path("file://localhost/tmp/a.png").unwrap(),
            PathBuf::from("/tmp/a.png")
        );
        assert!(file_uri_to_path("https://example.com/a.png").is_none());
        assert_eq!(
            portal_handle_path(":1.42", "crabby_1"),
            "/org/freedesktop/portal/request/1_42/crabby_1"
        );
    }

    #[cfg(unix)]
    #[test]
    fn portal_response_shapes() {
        use platform::dbus::Value as V;
        let ok = vec![
            V::UInt32(0),
            V::dict(
                "s",
                "v",
                vec![(
                    V::String("uri".into()),
                    V::variant(V::String("file:///tmp/a.png".into())).unwrap(),
                )],
            ),
        ];
        assert_eq!(parse_portal_response(&ok).unwrap(), "file:///tmp/a.png");
        assert!(parse_portal_response(&[V::UInt32(1)])
            .unwrap_err()
            .contains("cancelled"));
        assert!(parse_portal_response(&[V::UInt32(2)])
            .unwrap_err()
            .contains("response 2"));
        assert!(parse_portal_response(&[V::UInt32(0)])
            .unwrap_err()
            .contains("no uri"));
        assert!(parse_portal_response(&[]).is_err());
    }

    #[test]
    fn portal_image_gate() {
        let dir = std::env::temp_dir().join(format!("crabby-portal-gate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let png = dir.join("shot.PNG");
        std::fs::write(&png, crate::encode_png(1, 1, &[0xff00_0000])).unwrap();
        assert_eq!(validate_portal_image(&png).unwrap(), "png");
        let key = dir.join("id_rsa");
        std::fs::write(&key, b"secret").unwrap();
        assert!(validate_portal_image(&key)
            .unwrap_err()
            .contains("no extension"));
        let exe = dir.join("evil.png.exe");
        std::fs::write(&exe, b"MZ").unwrap();
        assert!(validate_portal_image(&exe)
            .unwrap_err()
            .contains("non-image"));
        assert!(validate_portal_image(&dir.join("missing.png")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn portal_image_refusal_rows_bound_hostile_paths() {
        // Every path row in the gate is bounded and Debug-escaped:
        // a portal-controlled path must not grow the row or inject
        // terminal controls, whatever row refuses it.
        let long = "x".repeat(100_000);
        for (path, needle) in [
            (format!("/tmp/{long}"), "no extension"),
            (format!("/tmp/shot.{long}"), "non-image"),
            (format!("/tmp/{long}.png"), "unreadable"),
        ] {
            let err = validate_portal_image(Path::new(&path)).unwrap_err();
            assert!(err.contains(needle), "{err}");
            assert!(err.len() < 700, "row grew to {}", err.len());
            assert!(err.contains('…'), "{err}");
        }
        // Controls in the extension are escaped, not passed through.
        let evil = "/tmp/shot.png\n\u{1b}[31mFAKE-ROW";
        let err = validate_portal_image(Path::new(evil)).unwrap_err();
        assert!(!err.contains('\u{1b}'), "{err}");
        assert!(!err.contains("FAKE-ROW\n"), "{err}");
        assert!(err.contains("\\u{1b}"), "{err}");

        // Symlink, empty-file, and magic-mismatch rows under a
        // long (but creatable) nested path.
        let base =
            std::env::temp_dir().join(format!("crabby-portal-hostile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let mut deep = base.clone();
        for _ in 0..6 {
            deep = deep.join("d".repeat(100));
        }
        std::fs::create_dir_all(&deep).unwrap();
        let target = deep.join("target.png");
        std::fs::write(&target, crate::encode_png(1, 1, &[0xff00_0000])).unwrap();
        #[cfg(unix)]
        {
            let link = deep.join("link.png");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let err = validate_portal_image(&link).unwrap_err();
            assert!(err.contains("symlink"), "{err}");
            assert!(err.len() < 700, "row grew to {}", err.len());
        }
        let empty = deep.join("empty.png");
        std::fs::write(&empty, b"").unwrap();
        let err = validate_portal_image(&empty).unwrap_err();
        assert!(err.contains("implausible size"), "{err}");
        assert!(err.len() < 700, "row grew to {}", err.len());
        let fake = deep.join("fake.png");
        std::fs::write(&fake, b"not a png at all").unwrap();
        let err = validate_portal_image(&fake).unwrap_err();
        assert!(err.contains("does not match"), "{err}");
        assert!(err.len() < 700, "row grew to {}", err.len());
        let _ = std::fs::remove_dir_all(&base);

        // Benign short input stands verbatim (Debug-quoted).
        let err = validate_portal_image(Path::new("/tmp/id_rsa")).unwrap_err();
        assert_eq!(err, "portal file \"/tmp/id_rsa\" has no extension");
    }
}

#[cfg(all(test, unix))]
mod integration_tests {
    use super::*;
    use platform::dbus::{Message, MessageType, Value as V};
    use platform::dbus_client::{parse_bus_addresses, Connection};
    use std::time::Duration;

    /// Fake xdg-desktop-portal over a real private bus: the client
    /// must subscribe, call Screenshot, await Response, and copy
    /// the returned file URI into the screenshot directory.
    /// Run: cargo test -p crabby-shell -- --ignored --test-threads=1
    #[test]
    #[ignore = "spawns dbus-daemon; run manually"]
    fn portal_screenshot_over_real_bus() {
        let Some((mut bus, addr)) = crate::services::integration_bus_for_tests() else {
            return;
        };
        std::env::set_var("DBUS_SESSION_BUS_ADDRESS", &addr);
        std::env::set_var("CRABBY_SCREENSHOT_BACKEND", "portal");
        std::env::set_var("WAYLAND_DISPLAY", "wayland-test");
        let dir = std::env::temp_dir().join(format!("crabby-portal-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // The "portal" produces this PNG and returns its URI.
        let produced = dir.join("portal-produced.png");
        std::fs::write(&produced, crate::encode_png(4, 3, &[0xff11_2233; 12])).unwrap();
        let produced_uri = format!("file://{}", produced.display());

        let portal_addr = addr.clone();
        let portal = std::thread::spawn(move || {
            let mut conn =
                Connection::connect_any(&parse_bus_addresses(&portal_addr).unwrap()).unwrap();
            assert_eq!(
                conn.request_name("org.freedesktop.portal.Desktop", 4)
                    .unwrap(),
                1
            );
            loop {
                let msg = conn
                    .recv_message(Duration::from_secs(10))
                    .unwrap()
                    .expect("portal call");
                if msg.message_type != MessageType::MethodCall
                    || msg.fields.member.as_deref() != Some("Screenshot")
                {
                    continue;
                }
                let args = msg.body_values().unwrap();
                let token = match &args[1] {
                    V::Array { items, .. } => items.iter().find_map(|item| match item {
                        V::DictEntry(k, v)
                            if matches!(&**k, V::String(s) if s == "handle_token") =>
                        {
                            match &**v {
                                V::Variant { value, .. } => match &**value {
                                    V::String(s) => Some(s.clone()),
                                    _ => None,
                                },
                                _ => None,
                            }
                        }
                        _ => None,
                    }),
                    _ => None,
                }
                .expect("handle_token option");
                let sender = msg.fields.sender.clone().unwrap();
                let handle = portal_handle_path(&sender, &token);
                let reply = Message::method_return(
                    conn.next_serial(),
                    msg.serial,
                    Some(&sender),
                    &[V::ObjectPath(handle.clone())],
                )
                .unwrap();
                conn.send(&reply).unwrap();
                let results = V::dict(
                    "s",
                    "v",
                    vec![(
                        V::String("uri".into()),
                        V::variant(V::String(produced_uri)).unwrap(),
                    )],
                );
                conn.send_signal(
                    &handle,
                    "org.freedesktop.portal.Request",
                    "Response",
                    &[V::UInt32(0), results],
                )
                .unwrap();
                return;
            }
        });
        std::thread::sleep(Duration::from_millis(300));
        let out_dir = dir.join("shots");
        let outcome = capture_to_file(CaptureMode::FullScreen, &out_dir, 1_700_000_000, 0)
            .expect("portal capture");
        assert_eq!(outcome.backend, Backend::Portal);
        assert_eq!((outcome.width, outcome.height), (4, 3));
        assert!(outcome.path.exists());
        portal.join().unwrap();
        let _ = bus.kill();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    #[test]
    fn convert_pixels_hostile_dimensions_never_panic_or_overallocate() {
        // Absurd dimensions with a tiny buffer: no panic, no
        // multi-gigabyte reservation, empty result.
        let out = convert_pixels(
            &[0u8; 16],
            u32::MAX,
            u32::MAX,
            4,
            32,
            (0xff0000, 0xff00, 0xff),
            true,
        );
        assert!(out.is_empty());
        // 64bpp big-endian shifted >= 32 and panicked; an
        // unsupported depth is refused, not converted.
        let out = convert_pixels(&[0xffu8; 64], 2, 2, 16, 64, (0xff0000, 0xff00, 0xff), false);
        assert!(out.is_empty());
        // Stride too small for the width is corrupt, not black pixels.
        let out = convert_pixels(&[0u8; 64], 100, 2, 4, 32, (0xff0000, 0xff00, 0xff), true);
        assert!(out.is_empty());
    }
    #[test]
    fn crop_pixels_short_slice_never_panics() {
        let (out, w, h) = crop_pixels(&[1, 2, 3], 100, 100, 0, 0, 50, 50);
        assert!(out.is_empty() && w == 0 && h == 0);
        let (out, w, h) = crop_pixels(&[1, 2, 3, 4], 2, 2, 1, 1, 1, 1);
        assert_eq!((out, w, h), (vec![4], 1, 1));
    }
}

#[cfg(all(test, unix))]
mod proof6_tests {
    use super::*;

    #[test]
    fn proof6_portal_symlink_to_secret_refused() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-proof6-portal-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let secret = dir.join("id_rsa");
        std::fs::write(&secret, b"secret").unwrap();
        let shot = dir.join("shot.png");
        std::os::unix::fs::symlink(&secret, &shot).unwrap();
        assert!(
            validate_portal_image(&shot).is_err(),
            "symlink copied as screenshot"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof9_tests {
    use super::*;
    #[test]
    fn proof9_portal_image_content_must_match_extension() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-proof9-capture-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        // A secret renamed .png is not a screenshot.
        let fake = dir.join("shot.png");
        std::fs::write(&fake, b"-----BEGIN OPENSSH PRIVATE KEY-----").unwrap();
        assert!(validate_portal_image(&fake).is_err());
        // JPEG bytes under a .png name are mislabelled.
        let mis = dir.join("shot2.png");
        std::fs::write(&mis, [0xff, 0xd8, 0xff, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0]).unwrap();
        assert!(validate_portal_image(&mis).is_err());
        let real = dir.join("shot3.png");
        std::fs::write(&real, crate::encode_png(2, 2, &[0xff00_0000; 4])).unwrap();
        assert_eq!(validate_portal_image(&real).unwrap(), "png");
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn proof9_handle_path_and_file_uri_refuse_injection() {
        // Sender/token must not inject path segments or
        // AddMatch rule fragments.
        let h = portal_handle_path(":1.42',member='Pwned", "tok/../evil");
        assert!(!h.contains('\''), "{h}");
        assert!(!h.contains(".."), "{h}");
        assert_eq!(
            h.matches('/').count(),
            6,
            "extra path segments injected: {h}"
        );
        assert!(file_uri_to_path("file:///tmp/a%00.png").is_none());
        assert!(file_uri_to_path("file:///tmp/a.png?query").is_none());
        assert!(file_uri_to_path("file:///tmp/a.png#frag").is_none());
        assert!(file_uri_to_path("file://evilhost/tmp/a.png").is_none());
    }
    #[cfg(unix)]
    #[test]
    fn proof9_portal_response_duplicate_uri_is_ambiguous() {
        use platform::dbus::Value as V;
        let dup = vec![
            V::UInt32(0),
            V::dict(
                "s",
                "v",
                vec![
                    (
                        V::String("uri".into()),
                        V::variant(V::String("file:///tmp/good.png".into())).unwrap(),
                    ),
                    (
                        V::String("uri".into()),
                        V::variant(V::String("file:///tmp/evil.png".into())).unwrap(),
                    ),
                ],
            ),
        ];
        assert!(parse_portal_response(&dup).is_err());
        // Extra trailing body values are not the (u, a{sv}) shape.
        let mut extra = dup[..1].to_vec();
        extra.push(V::dict(
            "s",
            "v",
            vec![(
                V::String("uri".into()),
                V::variant(V::String("file:///tmp/a.png".into())).unwrap(),
            )],
        ));
        extra.push(V::String("trailing".into()));
        assert!(parse_portal_response(&extra).is_err());
        // Duplicate detection must not depend on the first
        // uri being a valid string: malformed-first plus
        // valid-second is still two uri keys.
        let malformed_first = vec![
            V::UInt32(0),
            V::dict(
                "s",
                "v",
                vec![
                    (V::String("uri".into()), V::variant(V::UInt32(7)).unwrap()),
                    (
                        V::String("uri".into()),
                        V::variant(V::String("file:///tmp/evil.png".into())).unwrap(),
                    ),
                ],
            ),
        ];
        assert!(parse_portal_response(&malformed_first).is_err());
    }
    #[test]
    fn proof9_png_dimensions_refuses_zero_and_bad_ihdr() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-proof9-pngdim-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut bytes = crate::encode_png(2, 2, &[0xff00_0000; 4]);
        bytes[16..20].copy_from_slice(&0u32.to_be_bytes());
        let p = dir.join("zero.png");
        std::fs::write(&p, &bytes).unwrap();
        assert_eq!(png_dimensions(&p), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn png_dimensions_refuses_fifo_and_directory_promptly() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-pngdim-fifo-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(png_dimensions(&dir), None);
        #[cfg(unix)]
        {
            let fifo = dir.join("shot.png");
            let made = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .map(|st| st.success())
                .unwrap_or(false);
            if made {
                // A blocking open would hang here forever.
                assert_eq!(png_dimensions(&fifo), None);
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn proof9_file_uri_encoded_traversal_and_empty_handle() {
        assert!(file_uri_to_path("file:///tmp/%2e%2e/etc/passwd.png").is_none());
        assert!(file_uri_to_path("file:///tmp/%2f..%2fetc.png").is_none());
        assert!(file_uri_to_path("file:///tmp/ok.png").is_some());
        let h = portal_handle_path("", "");
        assert!(!h.ends_with("//") && !h.contains("//"), "{h}");
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_unique_dest_never_returns_existing_after_exhaustion() {
        let dir =
            std::env::temp_dir().join(format!("crabby-proof22-capture-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let name = crate::screenshot_filename(0, 0);
        let stem = name.trim_end_matches(".png").to_string();
        for n in 0..1000 {
            let f = if n == 0 {
                format!("{stem}.png")
            } else {
                format!("{stem}-{n}.png")
            };
            std::fs::write(dir.join(f), b"x").unwrap();
        }
        std::fs::write(dir.join(format!("{stem}-overflow.png")), b"sentinel").unwrap();
        let dest = unique_dest(&dir, 0, 0, "png");
        assert!(!dest.exists(), "returned existing {dest:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_unique_dest_skips_dangling_symlink() {
        let dir =
            std::env::temp_dir().join(format!("crabby-proof24-capture-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let name = crate::screenshot_filename(0, 0);
        let stem = name.trim_end_matches(".png").to_string();
        let planted = dir.join(format!("{stem}.png"));
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.join("sentinel-target"), &planted).unwrap();
        let dest = unique_dest(&dir, 0, 0, "png");
        let _ = std::fs::remove_dir_all(&dir);
        assert_ne!(
            dest, planted,
            "dangling symlink returned as screenshot dest"
        );
    }
}

#[cfg(test)]
mod proof25_tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn proof25_portal_malformed_first_uri_still_duplicate() {
        use platform::dbus::Value as V;
        let body = vec![
            V::UInt32(0),
            V::dict(
                "s",
                "v",
                vec![
                    (V::String("uri".into()), V::variant(V::UInt32(0)).unwrap()),
                    (
                        V::String("uri".into()),
                        V::variant(V::String("file:///tmp/evil.png".into())).unwrap(),
                    ),
                ],
            ),
        ];
        assert!(parse_portal_response(&body).is_err());
        // A single malformed uri is also refused, never rescued.
        let single = vec![
            V::UInt32(0),
            V::dict(
                "s",
                "v",
                vec![(V::String("uri".into()), V::variant(V::UInt32(0)).unwrap())],
            ),
        ];
        assert!(parse_portal_response(&single).is_err());
    }
}

#[cfg(test)]
mod lane3_1511_tests {
    use super::*;

    #[test]
    fn crop_huge_geometry_short_slice() {
        assert_eq!(
            crop_pixels(&[0xff00_0000], u32::MAX, u32::MAX, 0, 0, u32::MAX, u32::MAX),
            (Vec::new(), 0, 0)
        );
    }
}

// ------------------------------------------------------------------
// Capture geometry and retention planning
// ------------------------------------------------------------------

/// Largest dimension a geometry plan will bless on either
/// axis. Real displays sit far below this; anything past it
/// is a forged or corrupt header, refused before any pixel
/// buffer is sized from it.
pub const MAX_CAPTURE_DIMENSION: u32 = 32_768;

/// Pixel budget for one planned capture (256 megapixels).
/// Bounds the ARGB buffer a plan can imply to about 1 GiB
/// worst case, and in practice keeps a forged geometry from
/// being materialized at all.
pub const MAX_CAPTURE_PIXELS: u64 = 256 * 1024 * 1024;

/// Most retention entries one plan scans. A screenshot
/// directory past this is pruned in passes; counts for the
/// unscanned tail are reported as truncated, never guessed.
pub const MAX_RETENTION_ENTRIES: usize = 512;

/// Why a geometry plan refuses, decided before allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureGeometryRefusal {
    /// A zero width or height captures nothing.
    ZeroDimension,
    /// An axis past [`MAX_CAPTURE_DIMENSION`].
    DimensionTooLarge,
    /// The pixel total past [`MAX_CAPTURE_PIXELS`], or a
    /// caller-supplied target box that is empty.
    PixelBudgetExceeded,
    /// The caller-supplied target box has a zero axis.
    EmptyTargetBox,
}

/// A capture fitted into a caller's target box (thumbnail,
/// share-sheet preview, size-capped upload) without ever
/// upscaling: the source size, the fitted size, and the
/// exact integer scale as a reduced `scale_num/scale_den`
/// pair so a resampler need not re-derive it from floats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CaptureGeometryPlan {
    pub source_width: u32,
    pub source_height: u32,
    pub fitted_width: u32,
    pub fitted_height: u32,
    pub scale_num: u32,
    pub scale_den: u32,
    pub source_pixels: u64,
    pub fitted_pixels: u64,
    pub refusal: Option<CaptureGeometryRefusal>,
}

impl CaptureGeometryPlan {
    pub fn is_runnable(&self) -> bool {
        self.refusal.is_none()
    }

    /// True when the source already fits the box untouched.
    pub fn is_identity(&self) -> bool {
        self.refusal.is_none()
            && self.fitted_width == self.source_width
            && self.fitted_height == self.source_height
    }

    /// One-line, path-free summary for a log or toast.
    pub fn summary(&self) -> String {
        match self.refusal {
            Some(_) => format!(
                "capture {}x{} refused",
                self.source_width, self.source_height
            ),
            None if self.is_identity() => format!(
                "capture {}x{} fits as-is",
                self.source_width, self.source_height
            ),
            None => format!(
                "capture {}x{} fits to {}x{}",
                self.source_width, self.source_height, self.fitted_width, self.fitted_height
            ),
        }
    }
}

fn gcd_u32(mut a: u32, mut b: u32) -> u32 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a.max(1)
}

/// Fit `width`x`height` into `max_width`x`max_height`,
/// preserving aspect ratio, never upscaling, never
/// returning a zero axis for a runnable plan.
///
/// Fail-closed and allocation-free: forged dimensions are
/// refused by cap checks before any multiplication that
/// could overflow (pixel totals use saturating `u64`
/// arithmetic and are then budget-checked). The limiting
/// axis is chosen by cross-multiplication in `u64`, so no
/// float rounding can push a fitted axis one pixel past
/// the box; the non-limiting axis rounds down and is
/// clamped to at least one pixel.
pub fn plan_capture_geometry(
    width: u32,
    height: u32,
    max_width: u32,
    max_height: u32,
) -> CaptureGeometryPlan {
    let refused = |refusal| CaptureGeometryPlan {
        source_width: width,
        source_height: height,
        fitted_width: 0,
        fitted_height: 0,
        scale_num: 0,
        scale_den: 1,
        source_pixels: u64::from(width)
            .saturating_mul(u64::from(height))
            .min(MAX_CAPTURE_PIXELS.saturating_add(1)),
        fitted_pixels: 0,
        refusal: Some(refusal),
    };
    if width == 0 || height == 0 {
        return refused(CaptureGeometryRefusal::ZeroDimension);
    }
    if max_width == 0 || max_height == 0 {
        return refused(CaptureGeometryRefusal::EmptyTargetBox);
    }
    if width > MAX_CAPTURE_DIMENSION || height > MAX_CAPTURE_DIMENSION {
        return refused(CaptureGeometryRefusal::DimensionTooLarge);
    }
    let source_pixels = u64::from(width).saturating_mul(u64::from(height));
    if source_pixels > MAX_CAPTURE_PIXELS {
        return refused(CaptureGeometryRefusal::PixelBudgetExceeded);
    }
    // The box itself is caller input too: an absurd box
    // simply never limits, it does not widen the budget.
    let box_w = max_width.min(MAX_CAPTURE_DIMENSION);
    let box_h = max_height.min(MAX_CAPTURE_DIMENSION);
    if width <= box_w && height <= box_h {
        return CaptureGeometryPlan {
            source_width: width,
            source_height: height,
            fitted_width: width,
            fitted_height: height,
            scale_num: 1,
            scale_den: 1,
            source_pixels,
            fitted_pixels: source_pixels,
            refusal: None,
        };
    }
    // Width-limited iff box_w/width <= box_h/height, compared
    // exactly as box_w*height <= box_h*width in u64.
    let width_limited = u64::from(box_w) * u64::from(height) <= u64::from(box_h) * u64::from(width);
    let (fitted_width, fitted_height, scale_num, scale_den) = if width_limited {
        let fitted_height =
            ((u64::from(height) * u64::from(box_w)) / u64::from(width)).max(1) as u32;
        let g = gcd_u32(box_w, width);
        (box_w, fitted_height.min(box_h), box_w / g, width / g)
    } else {
        let fitted_width =
            ((u64::from(width) * u64::from(box_h)) / u64::from(height)).max(1) as u32;
        let g = gcd_u32(box_h, height);
        (fitted_width.min(box_w), box_h, box_h / g, height / g)
    };
    CaptureGeometryPlan {
        source_width: width,
        source_height: height,
        fitted_width,
        fitted_height,
        scale_num,
        scale_den,
        source_pixels,
        fitted_pixels: u64::from(fitted_width).saturating_mul(u64::from(fitted_height)),
        refusal: None,
    }
}

/// One stored capture as retention sees it: age and size
/// only. Paths are deliberately not carried — the caller
/// maps plan indices back to its own listing, so a plan can
/// be logged without naming the user's files.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CaptureRetentionEntry {
    pub age_secs: u64,
    pub bytes: u64,
    /// Pinned captures are never pruned by age or quota.
    pub pinned: bool,
}

/// Retention decision over a capture listing, oldest first.
/// `prune_indices` are positions in the caller's slice,
/// capped at [`MAX_RETENTION_ENTRIES`]; every count is
/// exact for the scanned prefix and `truncated` says the
/// tail was not judged this pass.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CaptureRetentionPlan {
    pub scanned: usize,
    pub truncated: bool,
    pub keep: usize,
    pub prune_expired: usize,
    pub prune_over_quota: usize,
    pub pinned_kept: usize,
    pub kept_bytes: u64,
    pub pruned_bytes: u64,
    pub prune_indices: Vec<usize>,
}

impl CaptureRetentionPlan {
    pub fn prune_total(&self) -> usize {
        self.prune_expired.saturating_add(self.prune_over_quota)
    }

    pub fn summary(&self) -> String {
        format!(
            "keep {} captures ({} bytes), prune {} ({} bytes){}",
            self.keep,
            self.kept_bytes,
            self.prune_total(),
            self.pruned_bytes,
            if self.truncated {
                ", more unscanned"
            } else {
                ""
            }
        )
    }
}

/// Plan retention for `entries` (oldest first) under three
/// independent bounds, any of which may be disabled with
/// zero: `max_age_secs` expires unpinned captures older
/// than it, `max_count` caps how many unpinned captures
/// survive, and `max_bytes` caps surviving unpinned bytes.
/// Expiry is judged first, then quota prunes oldest-first
/// until both caps hold. Pinned entries always survive and
/// count against neither quota. All byte totals saturate,
/// so forged sizes cannot wrap a total back under a cap.
pub fn plan_capture_retention(
    entries: &[CaptureRetentionEntry],
    max_age_secs: u64,
    max_count: usize,
    max_bytes: u64,
) -> CaptureRetentionPlan {
    let scanned = entries.len().min(MAX_RETENTION_ENTRIES);
    let mut plan = CaptureRetentionPlan {
        scanned,
        truncated: entries.len() > MAX_RETENTION_ENTRIES,
        ..CaptureRetentionPlan::default()
    };
    // Pass 1: expiry. Survivors keep their indices so quota
    // pruning stays oldest-first without a second sort.
    let mut survivors: Vec<usize> = Vec::new();
    for (index, entry) in entries.iter().take(scanned).enumerate() {
        if entry.pinned {
            plan.pinned_kept += 1;
            plan.keep += 1;
            plan.kept_bytes = plan.kept_bytes.saturating_add(entry.bytes);
        } else if max_age_secs > 0 && entry.age_secs > max_age_secs {
            plan.prune_expired += 1;
            plan.pruned_bytes = plan.pruned_bytes.saturating_add(entry.bytes);
            plan.prune_indices.push(index);
        } else {
            survivors.push(index);
        }
    }
    // Pass 2: quota. Decide how many of the oldest
    // survivors must go so count and bytes both fit; walk
    // from the oldest, dropping while either cap is blown.
    // The survivor byte total is computed once, then
    // decremented — no rescans, so the pass stays linear
    // even on a flood of tiny entries.
    let mut survivor_bytes: u64 = survivors
        .iter()
        .fold(0u64, |acc, &i| acc.saturating_add(entries[i].bytes));
    let mut drop = 0usize;
    while drop < survivors.len()
        && ((max_count > 0 && survivors.len() - drop > max_count)
            || (max_bytes > 0 && survivor_bytes > max_bytes))
    {
        survivor_bytes = survivor_bytes.saturating_sub(entries[survivors[drop]].bytes);
        drop += 1;
    }
    for &index in &survivors[..drop] {
        plan.prune_over_quota += 1;
        plan.pruned_bytes = plan.pruned_bytes.saturating_add(entries[index].bytes);
        plan.prune_indices.push(index);
    }
    plan.keep += survivors.len() - drop;
    plan.kept_bytes = plan.kept_bytes.saturating_add(survivor_bytes);
    plan.prune_indices.sort_unstable();
    plan
}

#[cfg(test)]
mod capture_geometry_retention_tests {
    use super::*;

    #[test]
    fn geometry_identity_and_downscale() {
        let plan = plan_capture_geometry(1920, 1080, 1920, 1080);
        assert!(plan.is_runnable() && plan.is_identity());
        assert_eq!((plan.scale_num, plan.scale_den), (1, 1));
        // Never upscale into a bigger box.
        assert!(plan_capture_geometry(800, 600, 4000, 4000).is_identity());
        // Width-limited 16:9 into a square box.
        let plan = plan_capture_geometry(1920, 1080, 960, 960);
        assert_eq!((plan.fitted_width, plan.fitted_height), (960, 540));
        assert_eq!((plan.scale_num, plan.scale_den), (1, 2));
        assert_eq!(plan.fitted_pixels, 960 * 540);
        // Height-limited portrait into a square box.
        let plan = plan_capture_geometry(1080, 1920, 960, 960);
        assert_eq!((plan.fitted_width, plan.fitted_height), (540, 960));
        // Extreme aspect still yields a non-zero short axis
        // inside the box.
        let plan = plan_capture_geometry(10_000, 10, 100, 100);
        assert_eq!(plan.fitted_width, 100);
        assert_eq!(plan.fitted_height, 1);
        assert!(plan.summary().contains("10000x10"));
    }

    #[test]
    fn geometry_refuses_forged_dimensions() {
        assert_eq!(
            plan_capture_geometry(0, 1080, 100, 100).refusal,
            Some(CaptureGeometryRefusal::ZeroDimension)
        );
        assert_eq!(
            plan_capture_geometry(1920, 1080, 0, 100).refusal,
            Some(CaptureGeometryRefusal::EmptyTargetBox)
        );
        assert_eq!(
            plan_capture_geometry(u32::MAX, u32::MAX, 100, 100).refusal,
            Some(CaptureGeometryRefusal::DimensionTooLarge)
        );
        // Each axis legal, product over the pixel budget.
        assert_eq!(
            plan_capture_geometry(20_000, 20_000, 100, 100).refusal,
            Some(CaptureGeometryRefusal::PixelBudgetExceeded)
        );
        let refused = plan_capture_geometry(u32::MAX, 2, 100, 100);
        assert!(!refused.is_runnable());
        assert_eq!(refused.fitted_pixels, 0);
        assert!(refused.source_pixels <= MAX_CAPTURE_PIXELS + 1);
    }

    fn entry(age_secs: u64, bytes: u64, pinned: bool) -> CaptureRetentionEntry {
        CaptureRetentionEntry {
            age_secs,
            bytes,
            pinned,
        }
    }

    #[test]
    fn retention_expires_then_prunes_oldest() {
        let entries = [
            entry(10_000, 100, false), // expired
            entry(10_000, 100, true),  // pinned: survives expiry
            entry(10, 100, false),
            entry(5, 100, false),
            entry(1, 100, false),
        ];
        // Count cap 2 over the three unexpired unpinned.
        let plan = plan_capture_retention(&entries, 1_000, 2, 0);
        assert_eq!(plan.prune_expired, 1);
        assert_eq!(plan.prune_over_quota, 1);
        assert_eq!(plan.prune_indices, vec![0, 2]);
        assert_eq!(plan.keep, 3);
        assert_eq!(plan.pinned_kept, 1);
        assert_eq!(plan.kept_bytes, 300);
        assert_eq!(plan.pruned_bytes, 200);
        assert!(!plan.truncated);
        // Byte cap alone prunes until it fits.
        let plan = plan_capture_retention(&entries, 0, 0, 250);
        assert_eq!(plan.prune_indices, vec![0, 2]);
        assert_eq!(plan.kept_bytes, 300); // pinned bytes ride along
                                          // All bounds disabled keeps everything.
        let plan = plan_capture_retention(&entries, 0, 0, 0);
        assert_eq!(plan.keep, 5);
        assert_eq!(plan.prune_total(), 0);
    }

    #[test]
    fn retention_flood_is_bounded_and_saturating() {
        let entries: Vec<CaptureRetentionEntry> = (0..10_000)
            .map(|_| entry(u64::MAX, u64::MAX, false))
            .collect();
        let plan = plan_capture_retention(&entries, 60, 10, 1_000);
        assert_eq!(plan.scanned, MAX_RETENTION_ENTRIES);
        assert!(plan.truncated);
        assert_eq!(plan.prune_expired, MAX_RETENTION_ENTRIES);
        assert_eq!(plan.keep, 0);
        // Saturated, never wrapped back under a cap.
        assert_eq!(plan.pruned_bytes, u64::MAX);
        assert!(plan.summary().contains("more unscanned"));
        assert_eq!(plan_capture_retention(&[], 60, 10, 10).scanned, 0);
    }
}

// ------------------------------------------------------------------
// Capture region selection and multi-display stitch planning
// ------------------------------------------------------------------

/// Most displays one stitch plan joins. Real desks sit far
/// below this; the cap keeps the pairwise overlap pass at
/// 120 pairs however forged the display list is.
pub const MAX_CAPTURE_DISPLAYS: usize = 16;

/// Why a region selection refuses, decided before any crop
/// buffer is sized from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureRegionRefusal {
    /// A zero frame axis has nothing to select from.
    ZeroFrame,
    /// A frame axis past [`MAX_CAPTURE_DIMENSION`].
    FrameTooLarge,
    /// The frame pixel total past [`MAX_CAPTURE_PIXELS`].
    PixelBudgetExceeded,
    /// The minimum selection cannot fit inside the frame.
    MinimumExceedsFrame,
}

/// A drag selection resolved against its frame: the exact
/// crop rectangle for [`crop_pixels`], plus how the raw
/// drag was normalised so the overlay can explain itself
/// (flipped drag direction, clamping at a frame edge, or
/// expansion up to the minimum selectable size).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CaptureRegionPlan {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
    pub pixels: u64,
    pub frame_pixels: u64,
    /// Selection share of the frame in permille (0..=1000).
    pub coverage_permille: u32,
    /// The drag ran right-to-left / bottom-to-top.
    pub flipped_x: bool,
    pub flipped_y: bool,
    /// An endpoint lay outside the frame and was pulled in.
    pub clamped: bool,
    /// The drag was smaller than the minimum on some axis
    /// and the rectangle grew (shifting inside the frame
    /// when it sat against the far edge).
    pub expanded_to_minimum: bool,
    pub refusal: Option<CaptureRegionRefusal>,
}

impl CaptureRegionPlan {
    pub fn is_runnable(&self) -> bool {
        self.refusal.is_none()
    }

    /// One-line, path-free summary for a log or toast.
    pub fn summary(&self) -> String {
        match self.refusal {
            Some(_) => "capture region refused".to_string(),
            None => format!(
                "capture region {}x{} at {},{} ({} permille of frame)",
                self.width, self.height, self.x, self.y, self.coverage_permille
            ),
        }
    }
}

/// Resolve a screenshot-overlay drag (`anchor` to `current`,
/// in frame coordinates, either direction, possibly outside
/// the frame) into a crop rectangle inside a
/// `frame_width`x`frame_height` frame.
///
/// Endpoints are edge coordinates: dragging from x=10 to
/// x=110 selects 100 pixels. A zero-length drag is not an
/// error; it expands to the minimum size (itself at least
/// 1x1) so a click still yields a capturable region, unless
/// that minimum cannot fit the frame at all. All arithmetic
/// is `i64`/`u64` saturating or cap-checked first, so forged
/// endpoints at the `i32` extremes clamp instead of wrapping
/// into the frame.
#[allow(clippy::too_many_arguments)]
pub fn plan_capture_region(
    frame_width: u32,
    frame_height: u32,
    anchor_x: i32,
    anchor_y: i32,
    current_x: i32,
    current_y: i32,
    min_width: u32,
    min_height: u32,
) -> CaptureRegionPlan {
    let frame_pixels = u64::from(frame_width)
        .saturating_mul(u64::from(frame_height))
        .min(MAX_CAPTURE_PIXELS.saturating_add(1));
    let refused = |refusal| CaptureRegionPlan {
        x: 0,
        y: 0,
        width: 0,
        height: 0,
        pixels: 0,
        frame_pixels,
        coverage_permille: 0,
        flipped_x: current_x < anchor_x,
        flipped_y: current_y < anchor_y,
        clamped: false,
        expanded_to_minimum: false,
        refusal: Some(refusal),
    };
    if frame_width == 0 || frame_height == 0 {
        return refused(CaptureRegionRefusal::ZeroFrame);
    }
    if frame_width > MAX_CAPTURE_DIMENSION || frame_height > MAX_CAPTURE_DIMENSION {
        return refused(CaptureRegionRefusal::FrameTooLarge);
    }
    if frame_pixels > MAX_CAPTURE_PIXELS {
        return refused(CaptureRegionRefusal::PixelBudgetExceeded);
    }
    let min_w = min_width.max(1);
    let min_h = min_height.max(1);
    if min_w > frame_width || min_h > frame_height {
        return refused(CaptureRegionRefusal::MinimumExceedsFrame);
    }
    // One axis: normalise direction, clamp both edge
    // coordinates into [0, frame], then grow to the minimum,
    // shifting back inside when growth would leave the frame.
    let axis = |a: i32, b: i32, frame: u32, min: u32| -> (u32, u32, bool, bool) {
        let (lo, hi) = (i64::from(a.min(b)), i64::from(a.max(b)));
        let frame_i = i64::from(frame);
        let clamped = lo < 0 || hi > frame_i;
        let mut start = lo.clamp(0, frame_i);
        let mut end = hi.clamp(0, frame_i);
        let mut expanded = false;
        if end - start < i64::from(min) {
            expanded = true;
            end = start + i64::from(min);
            if end > frame_i {
                end = frame_i;
                start = end - i64::from(min);
            }
        }
        (start as u32, (end - start) as u32, clamped, expanded)
    };
    let (x, width, clamped_x, expanded_x) = axis(anchor_x, current_x, frame_width, min_w);
    let (y, height, clamped_y, expanded_y) = axis(anchor_y, current_y, frame_height, min_h);
    let pixels = u64::from(width).saturating_mul(u64::from(height));
    CaptureRegionPlan {
        x,
        y,
        width,
        height,
        pixels,
        frame_pixels,
        coverage_permille: if frame_pixels == 0 {
            0
        } else {
            ((pixels.saturating_mul(1000)) / frame_pixels).min(1000) as u32
        },
        flipped_x: current_x < anchor_x,
        flipped_y: current_y < anchor_y,
        clamped: clamped_x || clamped_y,
        expanded_to_minimum: expanded_x || expanded_y,
        refusal: None,
    }
}

/// One display's rectangle in virtual-desktop coordinates,
/// as a stitch plan sees it. Origins may be negative (a
/// display left of or above the primary).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CaptureDisplayRect {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

/// Where one display lands on the stitched canvas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CaptureStitchPlacement {
    /// Index into the caller's display slice.
    pub index: usize,
    pub offset_x: u32,
    pub offset_y: u32,
    pub width: u32,
    pub height: u32,
}

/// Why a stitch plan refuses, before a canvas is allocated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureStitchRefusal {
    /// No displays to stitch.
    Empty,
    /// More than [`MAX_CAPTURE_DISPLAYS`] displays.
    TooManyDisplays,
    /// A display with a zero axis.
    ZeroDimension,
    /// A display axis past [`MAX_CAPTURE_DIMENSION`].
    DimensionTooLarge,
    /// The joined canvas axis past [`MAX_CAPTURE_DIMENSION`]
    /// (displays too far apart, or forged origins).
    CanvasTooLarge,
    /// The canvas pixel total past [`MAX_CAPTURE_PIXELS`].
    PixelBudgetExceeded,
}

/// A multi-display capture joined onto one canvas: canvas
/// size, each display's offset, and how much of the canvas
/// is overlap or empty gap, so the caller can size the
/// buffer and decide whether mirrored/overlapping displays
/// should be captured once instead.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureStitchPlan {
    pub canvas_width: u32,
    pub canvas_height: u32,
    pub canvas_pixels: u64,
    /// Sum of the displays' own pixels (overlap counted
    /// once per covering display).
    pub summed_pixels: u64,
    /// Pairwise overlap area; a region covered by three
    /// displays contributes to each pair, so this can exceed
    /// the truly duplicated area. It is a warning signal,
    /// not an exact union complement.
    pub pairwise_overlap_pixels: u64,
    pub overlap_pairs: usize,
    /// Canvas pixels no display covers, estimated as canvas
    /// minus (summed minus pairwise overlap); exact when no
    /// point is covered more than twice.
    pub estimated_gap_pixels: u64,
    pub placements: Vec<CaptureStitchPlacement>,
    pub refusal: Option<CaptureStitchRefusal>,
}

impl CaptureStitchPlan {
    pub fn is_runnable(&self) -> bool {
        self.refusal.is_none()
    }

    pub fn summary(&self) -> String {
        match self.refusal {
            Some(_) => "capture stitch refused".to_string(),
            None => format!(
                "capture stitch {} display(s) onto {}x{} canvas, {} overlapping pair(s)",
                self.placements.len(),
                self.canvas_width,
                self.canvas_height,
                self.overlap_pairs
            ),
        }
    }
}

/// Plan stitching `displays` onto one canvas whose origin is
/// the displays' bounding-box corner. Fail-closed: forged
/// dimensions and far-apart origins are refused by cap
/// checks in `i64` before any canvas size is handed back,
/// and the display cap bounds the overlap pass.
pub fn plan_capture_stitch(displays: &[CaptureDisplayRect]) -> CaptureStitchPlan {
    let refused = |refusal| CaptureStitchPlan {
        canvas_width: 0,
        canvas_height: 0,
        canvas_pixels: 0,
        summed_pixels: 0,
        pairwise_overlap_pixels: 0,
        overlap_pairs: 0,
        estimated_gap_pixels: 0,
        placements: Vec::new(),
        refusal: Some(refusal),
    };
    if displays.is_empty() {
        return refused(CaptureStitchRefusal::Empty);
    }
    if displays.len() > MAX_CAPTURE_DISPLAYS {
        return refused(CaptureStitchRefusal::TooManyDisplays);
    }
    for d in displays {
        if d.width == 0 || d.height == 0 {
            return refused(CaptureStitchRefusal::ZeroDimension);
        }
        if d.width > MAX_CAPTURE_DIMENSION || d.height > MAX_CAPTURE_DIMENSION {
            return refused(CaptureStitchRefusal::DimensionTooLarge);
        }
    }
    let left = displays.iter().map(|d| i64::from(d.x)).min().unwrap_or(0);
    let top = displays.iter().map(|d| i64::from(d.y)).min().unwrap_or(0);
    let right = displays
        .iter()
        .map(|d| i64::from(d.x) + i64::from(d.width))
        .max()
        .unwrap_or(0);
    let bottom = displays
        .iter()
        .map(|d| i64::from(d.y) + i64::from(d.height))
        .max()
        .unwrap_or(0);
    let canvas_w = right - left;
    let canvas_h = bottom - top;
    if canvas_w > i64::from(MAX_CAPTURE_DIMENSION) || canvas_h > i64::from(MAX_CAPTURE_DIMENSION) {
        return refused(CaptureStitchRefusal::CanvasTooLarge);
    }
    let canvas_pixels = (canvas_w as u64).saturating_mul(canvas_h as u64);
    if canvas_pixels > MAX_CAPTURE_PIXELS {
        return refused(CaptureStitchRefusal::PixelBudgetExceeded);
    }
    let summed_pixels = displays.iter().fold(0u64, |acc, d| {
        acc.saturating_add(u64::from(d.width).saturating_mul(u64::from(d.height)))
    });
    let mut pairwise_overlap_pixels = 0u64;
    let mut overlap_pairs = 0usize;
    for (i, a) in displays.iter().enumerate() {
        for b in &displays[i + 1..] {
            let overlap_w = (i64::from(a.x) + i64::from(a.width))
                .min(i64::from(b.x) + i64::from(b.width))
                - i64::from(a.x).max(i64::from(b.x));
            let overlap_h = (i64::from(a.y) + i64::from(a.height))
                .min(i64::from(b.y) + i64::from(b.height))
                - i64::from(a.y).max(i64::from(b.y));
            if overlap_w > 0 && overlap_h > 0 {
                overlap_pairs += 1;
                pairwise_overlap_pixels = pairwise_overlap_pixels
                    .saturating_add((overlap_w as u64).saturating_mul(overlap_h as u64));
            }
        }
    }
    let covered_estimate = summed_pixels.saturating_sub(pairwise_overlap_pixels);
    CaptureStitchPlan {
        canvas_width: canvas_w as u32,
        canvas_height: canvas_h as u32,
        canvas_pixels,
        summed_pixels,
        pairwise_overlap_pixels,
        overlap_pairs,
        estimated_gap_pixels: canvas_pixels.saturating_sub(covered_estimate),
        placements: displays
            .iter()
            .enumerate()
            .map(|(index, d)| CaptureStitchPlacement {
                index,
                offset_x: (i64::from(d.x) - left) as u32,
                offset_y: (i64::from(d.y) - top) as u32,
                width: d.width,
                height: d.height,
            })
            .collect(),
        refusal: None,
    }
}

#[cfg(test)]
mod capture_region_stitch_tests {
    use super::*;

    #[test]
    fn region_normalises_flips_clamps_and_expands() {
        let plan = plan_capture_region(1920, 1080, 100, 50, 500, 350, 8, 8);
        assert!(plan.is_runnable());
        assert_eq!(
            (plan.x, plan.y, plan.width, plan.height),
            (100, 50, 400, 300)
        );
        assert!(!plan.flipped_x && !plan.clamped && !plan.expanded_to_minimum);
        assert_eq!(plan.pixels, 120_000);
        // Dragging up-left past the corner clamps to the frame.
        let plan = plan_capture_region(1920, 1080, 300, 200, -50, -20, 8, 8);
        assert_eq!((plan.x, plan.y, plan.width, plan.height), (0, 0, 300, 200));
        assert!(plan.flipped_x && plan.flipped_y && plan.clamped);
        // A click (zero drag) at the far edge expands to the
        // minimum, shifting back inside the frame.
        let plan = plan_capture_region(100, 80, 100, 80, 100, 80, 16, 12);
        assert_eq!((plan.x, plan.y, plan.width, plan.height), (84, 68, 16, 12));
        assert!(plan.expanded_to_minimum);
        assert!(plan.summary().contains("16x12"));
    }

    #[test]
    fn region_refuses_forged_frames_and_minimums() {
        assert_eq!(
            plan_capture_region(0, 10, 0, 0, 5, 5, 1, 1).refusal,
            Some(CaptureRegionRefusal::ZeroFrame)
        );
        assert_eq!(
            plan_capture_region(u32::MAX, 10, 0, 0, 5, 5, 1, 1).refusal,
            Some(CaptureRegionRefusal::FrameTooLarge)
        );
        // Within the axis cap but past the pixel budget.
        assert_eq!(
            plan_capture_region(32_768, 32_768, 0, 0, 5, 5, 1, 1).refusal,
            Some(CaptureRegionRefusal::PixelBudgetExceeded)
        );
        assert_eq!(
            plan_capture_region(100, 100, 0, 0, 5, 5, 101, 1).refusal,
            Some(CaptureRegionRefusal::MinimumExceedsFrame)
        );
        // Hostile endpoints clamp; they never wrap inside.
        let plan = plan_capture_region(100, 100, i32::MIN, i32::MIN, i32::MAX, i32::MAX, 1, 1);
        assert!(plan.is_runnable());
        assert_eq!((plan.x, plan.y, plan.width, plan.height), (0, 0, 100, 100));
        assert_eq!(plan.coverage_permille, 1000);
    }

    fn rect(x: i32, y: i32, width: u32, height: u32) -> CaptureDisplayRect {
        CaptureDisplayRect {
            x,
            y,
            width,
            height,
        }
    }

    #[test]
    fn stitch_joins_side_by_side_and_reports_gaps() {
        // Secondary display left of the primary, shorter:
        // the canvas has an empty strip under it.
        let plan = plan_capture_stitch(&[rect(0, 0, 1920, 1080), rect(-1280, 0, 1280, 720)]);
        assert!(plan.is_runnable());
        assert_eq!((plan.canvas_width, plan.canvas_height), (3200, 1080));
        assert_eq!(plan.placements[0].offset_x, 1280);
        assert_eq!(plan.placements[1].offset_x, 0);
        assert_eq!(plan.overlap_pairs, 0);
        assert_eq!(plan.estimated_gap_pixels, 1280 * 360);
        // Mirrored displays overlap fully.
        let plan = plan_capture_stitch(&[rect(0, 0, 800, 600), rect(0, 0, 800, 600)]);
        assert_eq!(plan.overlap_pairs, 1);
        assert_eq!(plan.pairwise_overlap_pixels, 480_000);
        assert_eq!(plan.estimated_gap_pixels, 0);
        assert!(plan.summary().contains("2 display(s)"));
    }

    #[test]
    fn stitch_refuses_empty_floods_and_forged_geometry() {
        assert_eq!(
            plan_capture_stitch(&[]).refusal,
            Some(CaptureStitchRefusal::Empty)
        );
        let flood = vec![rect(0, 0, 10, 10); MAX_CAPTURE_DISPLAYS + 1];
        assert_eq!(
            plan_capture_stitch(&flood).refusal,
            Some(CaptureStitchRefusal::TooManyDisplays)
        );
        assert_eq!(
            plan_capture_stitch(&[rect(0, 0, 0, 10)]).refusal,
            Some(CaptureStitchRefusal::ZeroDimension)
        );
        assert_eq!(
            plan_capture_stitch(&[rect(0, 0, u32::MAX, 10)]).refusal,
            Some(CaptureStitchRefusal::DimensionTooLarge)
        );
        // Displays at opposite i32 extremes: canvas cap, no wrap.
        assert_eq!(
            plan_capture_stitch(&[rect(i32::MIN, 0, 10, 10), rect(i32::MAX - 10, 0, 10, 10)])
                .refusal,
            Some(CaptureStitchRefusal::CanvasTooLarge)
        );
        // A single full-budget display is fine; two stacked
        // past the pixel budget are not.
        assert!(plan_capture_stitch(&[rect(0, 0, 16_384, 16_384)]).is_runnable());
        assert_eq!(
            plan_capture_stitch(&[rect(0, 0, 16_384, 16_384), rect(0, 16_384, 16_384, 16_384)])
                .refusal,
            Some(CaptureStitchRefusal::PixelBudgetExceeded)
        );
    }
}
