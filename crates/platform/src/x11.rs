//! Linux X11 backend via direct libX11 FFI (no crates).
//!
//! Clipboard/primary selections with ICCCM INCR incremental transfers in
//! both directions, XDND drop target *and* drag source (dragging files
//! out to other apps runs a modal pointer-grab loop), and the usual
//! window/input/present plumbing behind the `Window` trait.
//!
//! IME: XIM (`XOpenIM`/`XCreateIC`) with preedit callbacks when an
//! input method is running (`XMODIFIERS=@im=…`, ibus/fcitx/…), so
//! composition shows underlined in the focused field and the IM
//! draws its own candidate window at the spot location we report.
//! Without an IM, Xlib compose sequences (`XLookupString` +
//! `XComposeStatus`, locale Compose file) and our own dead-key table
//! handle ´+e → é style input, with the pending accent shown as
//! preedit.
//!
//! HiDPI: the scale factor comes from `CRABBY_SCALE`, else the
//! `Xft.dpi` X resource (GNOME/KDE set it to 96×scale, fractional
//! included), else `GDK_SCALE`/`QT_SCALE_FACTOR`. The X window is
//! created at device-pixel size; events are converted back to
//! logical pixels. `RESOURCE_MANAGER` property changes (display
//! scale changed in Settings) re-read `Xft.dpi` live.

#![allow(non_camel_case_types, dead_code)]

use crate::clipboard::{IncrReceiver, IncrSender, OwnedClipboard, INCR_THRESHOLD};
use crate::dnd;
use crate::ime::{parse_xft_dpi, ComposeOutcome, ComposeState, DeadKey};
use crate::{
    Composition, CursorShape, Event, Key, Modifiers, MouseButton, PlatformError, Window,
    WindowConfig,
};
use foundation::ScaleFactor;
use std::collections::VecDeque;
use std::ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void, CString};
use std::path::PathBuf;
use std::ptr;
use std::time::{Duration, Instant};

type Display = c_void;
type Visual = c_void;
type XID = c_ulong;
type Atom = c_ulong;
type GC = *mut c_void;

const KEY_PRESS: c_int = 2;
const KEY_RELEASE: c_int = 3;
const BUTTON_PRESS: c_int = 4;
const BUTTON_RELEASE: c_int = 5;
const MOTION_NOTIFY: c_int = 6;
const EXPOSE: c_int = 12;
const CONFIGURE_NOTIFY: c_int = 22;
const CLIENT_MESSAGE: c_int = 33;
const FOCUS_IN: c_int = 9;
const FOCUS_OUT: c_int = 10;
const PROPERTY_NOTIFY: c_int = 28;
const SELECTION_CLEAR: c_int = 29;
const SELECTION_REQUEST: c_int = 30;
const SELECTION_NOTIFY: c_int = 31;
const LEAVE_NOTIFY: c_int = 8;
const PROP_MODE_REPLACE: c_int = 0;
const XA_PRIMARY: Atom = 1;
const XA_ATOM: Atom = 4;
const XA_STRING: Atom = 31;
const XA_WM_NAME: Atom = 39;
const XA_WM_ICON_NAME: Atom = 37;
const XA_WM_NORMAL_HINTS: Atom = 40;
const XA_WM_SIZE_HINTS: Atom = 41;
const CURRENT_TIME: c_ulong = 0;
const GRAB_SUCCESS: c_int = 0;
const GRAB_MODE_ASYNC: c_int = 1;
/// PropertyNotify states.
const PROP_NEW_VALUE: c_int = 0;
const PROP_DELETE: c_int = 1;

const EVENT_MASK: c_long = (1 << 0)   // KeyPress
    | (1 << 1)                        // KeyRelease
    | (1 << 2)                        // ButtonPress
    | (1 << 3)                        // ButtonRelease
    | (1 << 5)                        // LeaveWindow
    | (1 << 6)                        // PointerMotion
    | (1 << 15)                       // Exposure
    | (1 << 17)                       // StructureNotify
    | (1 << 21)                       // FocusChange
    | (1 << 22); // PropertyChange (INCR receive)

#[repr(C)]
#[derive(Clone, Copy)]
struct XKeyEvent {
    kind: c_int,
    serial: c_ulong,
    send_event: c_int,
    display: *mut Display,
    window: XID,
    root: XID,
    subwindow: XID,
    time: c_ulong,
    x: c_int,
    y: c_int,
    x_root: c_int,
    y_root: c_int,
    state: c_uint,
    keycode: c_uint,
    same_screen: c_int,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct XButtonEvent {
    kind: c_int,
    serial: c_ulong,
    send_event: c_int,
    display: *mut Display,
    window: XID,
    root: XID,
    subwindow: XID,
    time: c_ulong,
    x: c_int,
    y: c_int,
    x_root: c_int,
    y_root: c_int,
    state: c_uint,
    button: c_uint,
    same_screen: c_int,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct XMotionEvent {
    kind: c_int,
    serial: c_ulong,
    send_event: c_int,
    display: *mut Display,
    window: XID,
    root: XID,
    subwindow: XID,
    time: c_ulong,
    x: c_int,
    y: c_int,
    x_root: c_int,
    y_root: c_int,
    state: c_uint,
    is_hint: c_char,
    same_screen: c_int,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct XConfigureEvent {
    kind: c_int,
    serial: c_ulong,
    send_event: c_int,
    display: *mut Display,
    event: XID,
    window: XID,
    x: c_int,
    y: c_int,
    width: c_int,
    height: c_int,
    border_width: c_int,
    above: XID,
    override_redirect: c_int,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct XClientMessageEvent {
    kind: c_int,
    serial: c_ulong,
    send_event: c_int,
    display: *mut Display,
    window: XID,
    message_type: Atom,
    format: c_int,
    data: [c_long; 5],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct XSelectionClearEvent {
    kind: c_int,
    serial: c_ulong,
    send_event: c_int,
    display: *mut Display,
    window: XID,
    selection: Atom,
    time: c_ulong,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct XSelectionRequestEvent {
    kind: c_int,
    serial: c_ulong,
    send_event: c_int,
    display: *mut Display,
    owner: XID,
    requestor: XID,
    selection: Atom,
    target: Atom,
    property: Atom,
    time: c_ulong,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct XSelectionEvent {
    kind: c_int,
    serial: c_ulong,
    send_event: c_int,
    display: *mut Display,
    requestor: XID,
    selection: Atom,
    target: Atom,
    property: Atom,
    time: c_ulong,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct XPropertyEvent {
    kind: c_int,
    serial: c_ulong,
    send_event: c_int,
    display: *mut Display,
    window: XID,
    atom: Atom,
    time: c_ulong,
    state: c_int,
}

#[repr(C)]
union XEvent {
    kind: c_int,
    key: XKeyEvent,
    button: XButtonEvent,
    motion: XMotionEvent,
    configure: XConfigureEvent,
    client: XClientMessageEvent,
    selection_clear: XSelectionClearEvent,
    selection_request: XSelectionRequestEvent,
    selection: XSelectionEvent,
    property: XPropertyEvent,
    pad: [c_long; 24],
}

#[repr(C)]
struct XImage {
    width: c_int,
    height: c_int,
    xoffset: c_int,
    format: c_int,
    data: *mut c_char,
    byte_order: c_int,
    bitmap_unit: c_int,
    bitmap_bit_order: c_int,
    bitmap_pad: c_int,
    depth: c_int,
    bytes_per_line: c_int,
    bits_per_pixel: c_int,
    red_mask: c_ulong,
    green_mask: c_ulong,
    blue_mask: c_ulong,
    obdata: *mut c_void,
    // function pointers follow; opaque tail
    funcs: [usize; 6],
}

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

#[link(name = "X11")]
extern "C" {
    fn XOpenDisplay(name: *const c_char) -> *mut Display;
    fn XCloseDisplay(dpy: *mut Display) -> c_int;
    fn XDefaultScreen(dpy: *mut Display) -> c_int;
    fn XRootWindow(dpy: *mut Display, screen: c_int) -> XID;
    fn XDefaultVisual(dpy: *mut Display, screen: c_int) -> *mut Visual;
    fn XDefaultDepth(dpy: *mut Display, screen: c_int) -> c_int;
    fn XCreateSimpleWindow(
        dpy: *mut Display,
        parent: XID,
        x: c_int,
        y: c_int,
        w: c_uint,
        h: c_uint,
        border_width: c_uint,
        border: c_ulong,
        background: c_ulong,
    ) -> XID;
    fn XSelectInput(dpy: *mut Display, w: XID, mask: c_long) -> c_int;
    fn XMapWindow(dpy: *mut Display, w: XID) -> c_int;
    fn XRaiseWindow(dpy: *mut Display, w: XID) -> c_int;
    fn XSetInputFocus(dpy: *mut Display, focus: XID, revert_to: c_int, time: c_ulong) -> c_int;
    fn XInternAtom(dpy: *mut Display, name: *const c_char, only_if_exists: c_int) -> Atom;
    fn XSetWMProtocols(dpy: *mut Display, w: XID, protocols: *mut Atom, count: c_int) -> c_int;
    fn XCreateGC(dpy: *mut Display, drawable: XID, mask: c_ulong, values: *mut c_void) -> GC;
    fn XFreeGC(dpy: *mut Display, gc: GC) -> c_int;
    fn XCreateImage(
        dpy: *mut Display,
        visual: *mut Visual,
        depth: c_uint,
        format: c_int,
        offset: c_int,
        data: *mut c_char,
        w: c_uint,
        h: c_uint,
        bitmap_pad: c_int,
        bytes_per_line: c_int,
    ) -> *mut XImage;
    fn XDestroyImage(image: *mut XImage) -> c_int;
    fn XPutImage(
        dpy: *mut Display,
        drawable: XID,
        gc: GC,
        image: *mut XImage,
        src_x: c_int,
        src_y: c_int,
        dst_x: c_int,
        dst_y: c_int,
        w: c_uint,
        h: c_uint,
    ) -> c_int;
    fn XPending(dpy: *mut Display) -> c_int;
    fn XNextEvent(dpy: *mut Display, event: *mut XEvent) -> c_int;
    fn XLookupString(
        event: *mut XKeyEvent,
        buffer: *mut c_char,
        len: c_int,
        keysym: *mut c_ulong,
        status: *mut XComposeStatus,
    ) -> c_int;
    fn XSupportsLocale() -> c_int;
    fn XLookupKeysym(event: *mut XKeyEvent, index: c_int) -> c_ulong;
    fn XChangeKeyboardMapping(
        dpy: *mut Display,
        first_keycode: c_int,
        keysyms_per_keycode: c_int,
        keysyms: *mut c_ulong,
        num_codes: c_int,
    ) -> c_int;
    fn XSetLocaleModifiers(modifiers: *const c_char) -> *mut c_char;
    fn XOpenIM(
        dpy: *mut Display,
        db: *mut c_void,
        res_name: *mut c_char,
        res_class: *mut c_char,
    ) -> *mut c_void;
    fn XCloseIM(im: *mut c_void) -> c_int;
    fn XGetIMValues(im: *mut c_void, ...) -> *mut c_char;
    fn XCreateIC(im: *mut c_void, ...) -> *mut c_void;
    fn XDestroyIC(ic: *mut c_void);
    fn XSetICValues(ic: *mut c_void, ...) -> *mut c_char;
    fn XSetICFocus(ic: *mut c_void);
    fn XUnsetICFocus(ic: *mut c_void);
    fn XmbResetIC(ic: *mut c_void) -> *mut c_char;
    fn XFilterEvent(event: *mut XEvent, window: XID) -> c_int;
    fn Xutf8LookupString(
        ic: *mut c_void,
        event: *mut XKeyEvent,
        buffer: *mut c_char,
        len: c_int,
        keysym: *mut c_ulong,
        status: *mut c_int,
    ) -> c_int;
    fn XVaCreateNestedList(dummy: c_int, ...) -> *mut c_void;
    fn XResizeWindow(dpy: *mut Display, w: XID, width: c_uint, height: c_uint) -> c_int;
    fn XFlush(dpy: *mut Display) -> c_int;
    fn XDestroyWindow(dpy: *mut Display, w: XID) -> c_int;
    fn XConnectionNumber(dpy: *mut Display) -> c_int;
    fn XSetSelectionOwner(dpy: *mut Display, selection: Atom, owner: XID, time: c_ulong) -> c_int;
    fn XGetSelectionOwner(dpy: *mut Display, selection: Atom) -> XID;
    fn XConvertSelection(
        dpy: *mut Display,
        selection: Atom,
        target: Atom,
        property: Atom,
        requestor: XID,
        time: c_ulong,
    ) -> c_int;
    fn XChangeProperty(
        dpy: *mut Display,
        w: XID,
        property: Atom,
        ty: Atom,
        format: c_int,
        mode: c_int,
        data: *const u8,
        nelements: c_int,
    ) -> c_int;
    fn XGetWindowProperty(
        dpy: *mut Display,
        w: XID,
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
    fn XSendEvent(
        dpy: *mut Display,
        w: XID,
        propagate: c_int,
        mask: c_long,
        event: *mut XEvent,
    ) -> c_int;
    fn XFree(data: *mut c_void) -> c_int;
    fn XCreateFontCursor(dpy: *mut Display, shape: c_uint) -> XID;
    fn XDefineCursor(dpy: *mut Display, w: XID, cursor: XID) -> c_int;
    fn XFreeCursor(dpy: *mut Display, cursor: XID) -> c_int;
    fn XDeleteProperty(dpy: *mut Display, w: XID, property: Atom) -> c_int;
    fn XGrabPointer(
        dpy: *mut Display,
        grab_window: XID,
        owner_events: c_int,
        event_mask: c_uint,
        pointer_mode: c_int,
        keyboard_mode: c_int,
        confine_to: XID,
        cursor: XID,
        time: c_ulong,
    ) -> c_int;
    fn XUngrabPointer(dpy: *mut Display, time: c_ulong) -> c_int;
    fn XChangeActivePointerGrab(
        dpy: *mut Display,
        event_mask: c_uint,
        cursor: XID,
        time: c_ulong,
    ) -> c_int;
    fn XQueryPointer(
        dpy: *mut Display,
        w: XID,
        root_return: *mut XID,
        child_return: *mut XID,
        root_x: *mut c_int,
        root_y: *mut c_int,
        win_x: *mut c_int,
        win_y: *mut c_int,
        mask_return: *mut c_uint,
    ) -> c_int;
    fn XMoveWindow(dpy: *mut Display, w: XID, x: c_int, y: c_int) -> c_int;
    fn XGetAtomName(dpy: *mut Display, atom: Atom) -> *mut c_char;
    fn XTranslateCoordinates(
        dpy: *mut Display,
        src: XID,
        dest: XID,
        src_x: c_int,
        src_y: c_int,
        dest_x: *mut c_int,
        dest_y: *mut c_int,
        child_return: *mut XID,
    ) -> c_int;
}

extern "C" {
    fn poll(fds: *mut PollFd, nfds: c_ulong, timeout_ms: c_int) -> c_int;
    fn setlocale(category: c_int, locale: *const c_char) -> *mut c_char;
}

const LC_ALL: c_int = 6;

/// `XComposeStatus` for `XLookupString` compose sequences.
#[repr(C)]
#[derive(Clone, Copy)]
struct XComposeStatus {
    compose_ptr: *mut c_void,
    chars_matched: c_int,
}

/// `XPoint` for the XIM spot location.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct XPoint {
    x: i16,
    y: i16,
}

/// `XIMCallback`.
#[repr(C)]
#[derive(Clone, Copy)]
struct XimCallback {
    client_data: *mut c_void,
    callback: Option<unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void)>,
}

/// `XIMText`.
#[repr(C)]
struct XimText {
    length: u16,
    feedback: *mut c_ulong,
    encoding_is_wchar: c_int,
    string: *mut c_char, // union { char *multi_byte; wchar_t *wide_char; }
}

/// `XIMPreeditDrawCallbackStruct`.
#[repr(C)]
struct XimPreeditDraw {
    caret: c_int,
    chg_first: c_int,
    chg_length: c_int,
    text: *mut XimText,
}

/// `XIMStyles`.
#[repr(C)]
struct XimStyles {
    count_styles: u16,
    supported_styles: *mut c_ulong,
}

// XIM input-style bits (X11/Xlib.h).
const XIM_PREEDIT_AREA: c_ulong = 0x0001;
const XIM_PREEDIT_CALLBACKS: c_ulong = 0x0002;
const XIM_PREEDIT_POSITION: c_ulong = 0x0004;
const XIM_PREEDIT_NOTHING: c_ulong = 0x0008;
const XIM_STATUS_NOTHING: c_ulong = 0x0400;
// Xutf8LookupString status return values.
const X_LOOKUP_NONE: c_int = 0;
const X_LOOKUP_CHARS: c_int = 1;
const X_LOOKUP_KEYSYM: c_int = 2;
const X_LOOKUP_BOTH: c_int = 3;

/// State shared with the XIM preedit callbacks. Heap-boxed so its
/// address is stable when `X11Window` moves; callbacks fire from
/// inside `XFilterEvent`/`Xutf8LookupString` on the UI thread and
/// only queue events here, drained by `translate` afterwards.
struct ImeShared {
    queue: VecDeque<Event>,
    composition: Composition,
}

unsafe extern "C" fn xim_preedit_start(
    _ic: *mut c_void,
    client_data: *mut c_void,
    _call_data: *mut c_void,
) {
    let shared = &mut *(client_data as *mut ImeShared);
    shared.composition = Composition::default();
}

unsafe extern "C" fn xim_preedit_done(
    _ic: *mut c_void,
    client_data: *mut c_void,
    _call_data: *mut c_void,
) {
    let shared = &mut *(client_data as *mut ImeShared);
    shared.composition = Composition::default();
    crate::push_bounded(&mut shared.queue, Event::Preedit(None));
}

unsafe extern "C" fn xim_preedit_draw(
    _ic: *mut c_void,
    client_data: *mut c_void,
    call_data: *mut c_void,
) {
    let shared = &mut *(client_data as *mut ImeShared);
    if call_data.is_null() {
        return;
    }
    let draw = &*(call_data as *const XimPreeditDraw);
    let insert = if draw.text.is_null() {
        String::new()
    } else {
        let text = &*draw.text;
        // Length is IM-supplied: cap it and never dereference a
        // null string (the wchar branch previously did).
        let len = (text.length as usize).min(crate::ime::MAX_COMPOSITION_BYTES);
        if text.string.is_null() || len == 0 {
            String::new()
        } else if text.encoding_is_wchar != 0 {
            // wchar_t is 32-bit on Linux; convert code points.
            let wide = std::slice::from_raw_parts(text.string as *const u32, len);
            wide.iter()
                .filter_map(|&cp| char::from_u32(cp))
                .collect::<String>()
        } else {
            // Multi-byte in the locale encoding; UTF-8 locales (the
            // norm) decode exactly, others lossily.
            let bytes = std::slice::from_raw_parts(text.string as *const u8, len);
            String::from_utf8_lossy(bytes).into_owned()
        }
    };
    shared
        .composition
        .apply_xim_edit(draw.chg_first, draw.chg_length, &insert, draw.caret);
    let event = if shared.composition.is_empty() {
        Event::Preedit(None)
    } else {
        Event::Preedit(Some(shared.composition.clone()))
    };
    crate::push_bounded(&mut shared.queue, event);
}

unsafe extern "C" fn xim_preedit_caret(
    _ic: *mut c_void,
    _client_data: *mut c_void,
    _call_data: *mut c_void,
) {
    // Caret moves arrive with the next preedit-draw; nothing to do.
}

pub(crate) fn modifiers_from_state(state: c_uint) -> Modifiers {
    Modifiers {
        shift: state & 1 != 0,
        ctrl: state & 4 != 0,
        alt: state & 8 != 0,
        meta: state & 64 != 0,
    }
}

pub(crate) fn key_from_keysym(sym: c_ulong) -> Key {
    match sym {
        0xff0d | 0xff8d => Key::Enter,
        0xff1b => Key::Escape,
        0xff08 => Key::Backspace,
        0xffff => Key::Delete,
        0xff09 | 0xfe20 => Key::Tab,
        0x20 => Key::Space,
        0xff51 => Key::Left,
        0xff53 => Key::Right,
        0xff52 => Key::Up,
        0xff54 => Key::Down,
        0xff50 => Key::Home,
        0xff57 => Key::End,
        0xff55 => Key::PageUp,
        0xff56 => Key::PageDown,
        0xffbe..=0xffc9 => Key::F((sym - 0xffbe + 1) as u8),
        0x20..=0x7e => Key::Char(sym as u8 as char),
        _ => match char::from_u32(sym as u32) {
            Some(c) if !c.is_control() => Key::Char(c),
            _ => Key::Unknown(sym as u32),
        },
    }
}

/// Latin-1 encoding of a window title for legacy WM_NAME:
/// characters Latin-1 cannot represent become '-' (dashes) or '?'.
fn latin1_title(title: &str) -> Vec<u8> {
    title
        .chars()
        .map(|c| match c {
            '\u{2014}' | '\u{2013}' | '\u{2212}' => b'-',
            '\u{2018}' | '\u{2019}' => b'\'',
            '\u{201C}' | '\u{201D}' => b'"',
            '\u{2026}' => b'.',
            c if (c as u32) < 0x100 && c != '\0' => c as u8,
            _ => b'?',
        })
        .collect()
}

#[derive(Clone, Copy, Default)]
struct Atoms {
    clipboard: Atom,
    utf8_string: Atom,
    targets: Atom,
    text: Atom,
    crabby_clipboard: Atom,
    crabby_primary: Atom,
    crabby_drop: Atom,
    xdnd_aware: Atom,
    xdnd_enter: Atom,
    xdnd_position: Atom,
    xdnd_status: Atom,
    xdnd_leave: Atom,
    xdnd_drop: Atom,
    xdnd_finished: Atom,
    xdnd_selection: Atom,
    xdnd_action_copy: Atom,
    xdnd_action_move: Atom,
    xdnd_action_link: Atom,
    xdnd_action_ask: Atom,
    xdnd_action_private: Atom,
    gnome_copied_files: Atom,
    crabby_clip_target: Atom,
    xdnd_type_list: Atom,
    xdnd_action_list: Atom,
    uri_list: Atom,
    text_plain: Atom,
    text_plain_utf8: Atom,
    incr: Atom,
    image_png: Atom,
    resource_manager: Atom,
}

/// What a pending selection conversion should deliver when it completes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PendingKind {
    Text,
    Image,
    Drop,
}

struct PendingRequest {
    selection: Atom,
    property: Atom,
    kind: PendingKind,
    /// Set once the owner replies with type INCR.
    incr: Option<IncrReceiver>,
    /// Targets to try next when a conversion is refused, in
    /// order (file paste: GNOME -> uri-list -> UTF8 -> STRING).
    fallbacks: Vec<Atom>,
}

struct IncrSend {
    requestor: XID,
    property: Atom,
    target: Atom,
    sender: IncrSender,
    started: Instant,
}

pub struct X11Window {
    display: *mut Display,
    window: XID,
    gc: GC,
    screen: c_int,
    wm_delete: Atom,
    /// Logical size (layout units).
    width: u32,
    height: u32,
    /// Device-pixel size of the X window.
    phys_width: u32,
    phys_height: u32,
    scale: ScaleFactor,
    image: *mut XImage,
    image_w: u32,
    image_h: u32,
    buffer: Vec<u32>,
    queue: VecDeque<Event>,
    atoms: Atoms,
    root: XID,
    clipboard: OwnedClipboard,
    primary: OwnedClipboard,
    pending: Vec<PendingRequest>,
    incr_sends: Vec<IncrSend>,
    /// Incoming XDND drag (we are the target).
    xdnd_source: XID,
    xdnd_accept: bool,
    /// Negotiated action for the incoming XDND drag (suggested
    /// action from XdndPosition, restricted to XdndActionList).
    xdnd_action: Option<dnd::DropAction>,
    /// Actions the source offered in XdndActionList.
    xdnd_offered: Vec<dnd::DropAction>,
    /// XdndFinished held until the app confirms the drop plan
    /// (source, performed action, had paths, queued at).
    pending_xdnd_finish: Option<(XID, Option<dnd::DropAction>, bool, Instant)>,
    xdnd_drop_pos: (i32, i32),
    /// Outgoing drag payload served on XdndSelection while dragging out.
    drag_paths: Vec<PathBuf>,
    cursor: XID,
    /// Xlib compose-sequence state (no-IM path).
    compose_status: XComposeStatus,
    /// Dead-key fallback when neither XIM nor locale compose
    /// consumed the key.
    compose: ComposeState,
    /// XIM handles (null when no input method is available).
    xim: *mut c_void,
    xic: *mut c_void,
    /// Whether the chosen XIM style accepts a spot location.
    xim_spot: bool,
    ime_shared: Box<ImeShared>,
    text_input_rect: Option<(f32, f32, f32, f32)>,
    /// Minimum logical client size (`Window::set_min_size`),
    /// re-applied to `WM_NORMAL_HINTS` when the scale changes.
    min_size: Option<(u32, u32)>,
}

// The window is used from a single thread (the UI thread).
unsafe impl Send for X11Window {}

/// Read the `RESOURCE_MANAGER` root property (X resources string).
fn read_resource_manager(display: *mut Display, root: XID) -> Option<String> {
    unsafe {
        let atom_name = CString::new("RESOURCE_MANAGER").unwrap();
        let atom = XInternAtom(display, atom_name.as_ptr(), 1);
        if atom == 0 {
            return None;
        }
        let mut actual_type: Atom = 0;
        let mut actual_format: c_int = 0;
        let mut nitems: c_ulong = 0;
        let mut bytes_after: c_ulong = 0;
        let mut prop: *mut u8 = ptr::null_mut();
        let rc = XGetWindowProperty(
            display,
            root,
            atom,
            0,
            1 << 16,
            0,
            XA_STRING,
            &mut actual_type,
            &mut actual_format,
            &mut nitems,
            &mut bytes_after,
            &mut prop,
        );
        if rc != 0 || prop.is_null() || actual_format != 8 || nitems > 256 * 1024 {
            if !prop.is_null() {
                XFree(prop as *mut c_void);
            }
            return None;
        }
        let bytes = std::slice::from_raw_parts(prop, nitems as usize).to_vec();
        XFree(prop as *mut c_void);
        Some(String::from_utf8_lossy(&bytes).into_owned())
    }
}

/// `WM_SIZE_HINTS` encoding for a minimum size only (ICCCM
/// 4.1.2.3): 18 longs -- flags, x, y, width, height,
/// min_width, min_height, max_width, max_height,
/// width_inc, height_inc, min_aspect (num, den), max_aspect
/// (num, den), base_width, base_height, win_gravity -- with
/// only the PMinSize flag (1<<4) set, so no other hint is
/// claimed. Sizes are device pixels, as the WM sees them.
fn wm_normal_hints_min_size(min_width: u32, min_height: u32) -> [c_long; 18] {
    let mut hints = [0 as c_long; 18];
    hints[0] = 1 << 4; // PMinSize
    hints[5] = c_long::from(min_width);
    hints[6] = c_long::from(min_height);
    hints
}

/// Display scale: `CRABBY_SCALE` override, else `Xft.dpi` from the
/// X resources (96×scale, fractional), else `GDK_SCALE` /
/// `QT_SCALE_FACTOR`, else 1.0.
fn detect_scale(display: *mut Display, root: XID) -> ScaleFactor {
    if let Some(scale) = foundation::env_scale_override() {
        return scale;
    }
    if let Some(resources) = read_resource_manager(display, root) {
        if let Some(scale) = parse_xft_dpi(&resources) {
            return ScaleFactor::new(scale);
        }
    }
    for var in ["GDK_SCALE", "QT_SCALE_FACTOR"] {
        if let Ok(value) = std::env::var(var) {
            if let Some(scale) = foundation::parse_scale_override(&value) {
                return scale;
            }
        }
    }
    ScaleFactor::ONE
}

impl X11Window {
    pub fn new(config: &WindowConfig) -> Result<Self, PlatformError> {
        unsafe {
            let display = XOpenDisplay(ptr::null());
            if display.is_null() {
                return Err(PlatformError::NoDisplay(
                    "XOpenDisplay failed (DISPLAY unset?)".into(),
                ));
            }
            // Locale first: XIM and compose sequences need it. The
            // C/POSIX locale has no compose table, so fall back to a
            // UTF-8 locale for input purposes (app i18n is our own
            // and unaffected).
            let empty = CString::new("").unwrap();
            let current = setlocale(LC_ALL, empty.as_ptr());
            let current = if current.is_null() {
                String::new()
            } else {
                std::ffi::CStr::from_ptr(current)
                    .to_string_lossy()
                    .into_owned()
            };
            if current == "C" || current == "POSIX" || XSupportsLocale() == 0 {
                for candidate in ["C.UTF-8", "en_US.UTF-8"] {
                    let c = CString::new(candidate).unwrap();
                    if !setlocale(LC_ALL, c.as_ptr()).is_null() && XSupportsLocale() != 0 {
                        break;
                    }
                }
            }
            if XSupportsLocale() != 0 {
                XSetLocaleModifiers(empty.as_ptr());
            }
            let screen = XDefaultScreen(display);
            let root = XRootWindow(display, screen);
            let scale = detect_scale(display, root);
            let (phys_width, phys_height) = scale.physical_size(config.width, config.height);
            let window = XCreateSimpleWindow(
                display,
                root,
                0,
                0,
                phys_width,
                phys_height,
                0,
                0,
                0xff_1e1e2e,
            );
            XSelectInput(display, window, EVENT_MASK);
            // Watch RESOURCE_MANAGER on the root for Xft.dpi changes
            // (display-scale setting changed while running).
            XSelectInput(display, root, 1 << 22); // PropertyChangeMask
            let mut win = Self {
                display,
                window,
                gc: XCreateGC(display, window, 0, ptr::null_mut()),
                screen,
                wm_delete: 0,
                width: config.width,
                height: config.height,
                phys_width,
                phys_height,
                scale,
                image: ptr::null_mut(),
                image_w: 0,
                image_h: 0,
                buffer: Vec::new(),
                queue: VecDeque::new(),
                atoms: Atoms::default(),
                root,
                clipboard: OwnedClipboard::new(),
                primary: OwnedClipboard::new(),
                pending: Vec::new(),
                incr_sends: Vec::new(),
                xdnd_source: 0,
                xdnd_accept: false,
                xdnd_action: None,
                xdnd_offered: Vec::new(),
                pending_xdnd_finish: None,
                xdnd_drop_pos: (0, 0),
                drag_paths: Vec::new(),
                cursor: 0,
                compose_status: XComposeStatus {
                    compose_ptr: ptr::null_mut(),
                    chars_matched: 0,
                },
                compose: ComposeState::default(),
                xim: ptr::null_mut(),
                xic: ptr::null_mut(),
                xim_spot: false,
                ime_shared: Box::new(ImeShared {
                    queue: VecDeque::new(),
                    composition: Composition::default(),
                }),
                text_input_rect: None,
                min_size: None,
            };
            win.init_atoms();
            let protocols = CString::new("WM_PROTOCOLS").unwrap();
            let delete = CString::new("WM_DELETE_WINDOW").unwrap();
            win.wm_delete = XInternAtom(display, delete.as_ptr(), 0);
            let _ = XInternAtom(display, protocols.as_ptr(), 0);
            XSetWMProtocols(display, window, &mut win.wm_delete, 1);
            win.init_xim();
            win.set_title(&config.title);
            XMapWindow(display, window);
            XFlush(display);
            Ok(win)
        }
    }

    /// Open the input method and create an input context with
    /// preedit callbacks (preferred: we draw the composition
    /// underlined in the field) or, failing that, preedit-position
    /// (the IM draws it at our spot location). No IM running is
    /// normal on plain X11 — compose/dead-key handling covers it.
    fn init_xim(&mut self) {
        unsafe {
            let im = XOpenIM(
                self.display,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            );
            if im.is_null() {
                return;
            }
            // Query supported styles.
            let mut styles: *mut XimStyles = ptr::null_mut();
            let query = CString::new("queryInputStyle").unwrap();
            let failed = XGetIMValues(im, query.as_ptr(), &mut styles, ptr::null::<c_char>());
            let mut supported: Vec<c_ulong> = Vec::new();
            if failed.is_null() && !styles.is_null() {
                let count = ((*styles).count_styles as usize).min(1024);
                if !(*styles).supported_styles.is_null() && count > 0 {
                    supported =
                        std::slice::from_raw_parts((*styles).supported_styles, count).to_vec();
                }
                XFree(styles as *mut c_void);
            }
            let pick = |preedit: c_ulong| {
                supported
                    .iter()
                    .copied()
                    .find(|s| s & 0x000f == preedit && s & 0x0f00 != 0)
            };
            let style = pick(XIM_PREEDIT_CALLBACKS)
                .or_else(|| pick(XIM_PREEDIT_POSITION))
                .or_else(|| pick(XIM_PREEDIT_AREA))
                .or_else(|| pick(XIM_PREEDIT_NOTHING))
                .unwrap_or(XIM_PREEDIT_NOTHING | XIM_STATUS_NOTHING);
            let client_data = &mut *self.ime_shared as *mut ImeShared as *mut c_void;
            let cb = |f: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void)| XimCallback {
                client_data,
                callback: Some(f),
            };
            let start_cb = cb(xim_preedit_start);
            let done_cb = cb(xim_preedit_done);
            let draw_cb = cb(xim_preedit_draw);
            let caret_cb = cb(xim_preedit_caret);
            let name = |s: &str| CString::new(s).unwrap();
            let (n_style, n_client, n_focus, n_preedit) = (
                name("inputStyle"),
                name("clientWindow"),
                name("focusWindow"),
                name("preeditAttributes"),
            );
            let (n_start, n_done, n_draw, n_caret) = (
                name("preeditStartCallback"),
                name("preeditDoneCallback"),
                name("preeditDrawCallback"),
                name("preeditCaretCallback"),
            );
            let nested = if style & XIM_PREEDIT_CALLBACKS != 0 {
                XVaCreateNestedList(
                    0,
                    n_start.as_ptr(),
                    &start_cb,
                    n_done.as_ptr(),
                    &done_cb,
                    n_draw.as_ptr(),
                    &draw_cb,
                    n_caret.as_ptr(),
                    &caret_cb,
                    ptr::null::<c_char>(),
                )
            } else {
                ptr::null_mut()
            };
            let ic = if nested.is_null() {
                XCreateIC(
                    im,
                    n_style.as_ptr(),
                    style,
                    n_client.as_ptr(),
                    self.window,
                    n_focus.as_ptr(),
                    self.window,
                    ptr::null::<c_char>(),
                )
            } else {
                let ic = XCreateIC(
                    im,
                    n_style.as_ptr(),
                    style,
                    n_client.as_ptr(),
                    self.window,
                    n_focus.as_ptr(),
                    self.window,
                    n_preedit.as_ptr(),
                    nested,
                    ptr::null::<c_char>(),
                );
                XFree(nested);
                ic
            };
            if ic.is_null() {
                XCloseIM(im);
                return;
            }
            self.xim = im;
            self.xic = ic;
            self.xim_spot = style & (XIM_PREEDIT_POSITION | XIM_PREEDIT_AREA) != 0;
        }
    }

    /// Drain events queued by XIM callbacks into the main queue.
    fn drain_ime_queue(&mut self) {
        while let Some(event) = self.ime_shared.queue.pop_front() {
            crate::push_bounded(&mut self.queue, event);
        }
    }

    fn atom(&self, name: &str) -> Atom {
        match CString::new(name) {
            Ok(c) => unsafe { XInternAtom(self.display, c.as_ptr(), 0) },
            Err(_) => 0,
        }
    }

    fn init_atoms(&mut self) {
        self.atoms = Atoms {
            clipboard: self.atom("CLIPBOARD"),
            utf8_string: self.atom("UTF8_STRING"),
            targets: self.atom("TARGETS"),
            text: self.atom("TEXT"),
            crabby_clipboard: self.atom("CRABBY_CLIPBOARD"),
            crabby_primary: self.atom("CRABBY_PRIMARY"),
            crabby_drop: self.atom("CRABBY_DROP"),
            xdnd_aware: self.atom("XdndAware"),
            xdnd_enter: self.atom("XdndEnter"),
            xdnd_position: self.atom("XdndPosition"),
            xdnd_status: self.atom("XdndStatus"),
            xdnd_leave: self.atom("XdndLeave"),
            xdnd_drop: self.atom("XdndDrop"),
            xdnd_finished: self.atom("XdndFinished"),
            xdnd_selection: self.atom("XdndSelection"),
            xdnd_action_copy: self.atom("XdndActionCopy"),
            xdnd_action_move: self.atom("XdndActionMove"),
            xdnd_action_link: self.atom("XdndActionLink"),
            xdnd_action_ask: self.atom("XdndActionAsk"),
            xdnd_action_private: self.atom("XdndActionPrivate"),
            gnome_copied_files: self.atom(crate::clipboard::GNOME_COPIED_FILES),
            crabby_clip_target: self.atom(crate::clipboard::CRABBY_CLIP_TARGET),
            xdnd_type_list: self.atom("XdndTypeList"),
            xdnd_action_list: self.atom("XdndActionList"),
            uri_list: self.atom("text/uri-list"),
            text_plain: self.atom("text/plain"),
            text_plain_utf8: self.atom("text/plain;charset=utf-8"),
            incr: self.atom("INCR"),
            image_png: self.atom("image/png"),
            resource_manager: self.atom("RESOURCE_MANAGER"),
        };
        // Advertise XDND support (version in property).
        let version = dnd::XDND_VERSION;
        unsafe {
            XChangeProperty(
                self.display,
                self.window,
                self.atoms.xdnd_aware,
                XA_ATOM,
                32,
                PROP_MODE_REPLACE,
                &version as *const u32 as *const u8,
                1,
            );
        }
    }

    fn target_name(&self, target: Atom) -> Option<&'static str> {
        let a = &self.atoms;
        if target == a.targets {
            Some("TARGETS")
        } else if target == a.utf8_string {
            Some("UTF8_STRING")
        } else if target == a.text {
            Some("TEXT")
        } else if target == a.text_plain_utf8 {
            Some("text/plain;charset=utf-8")
        } else if target == a.text_plain {
            Some("text/plain")
        } else if target == a.uri_list {
            Some("text/uri-list")
        } else if target == a.gnome_copied_files {
            Some(crate::clipboard::GNOME_COPIED_FILES)
        } else if target == a.crabby_clip_target {
            Some(crate::clipboard::CRABBY_CLIP_TARGET)
        } else if target == XA_STRING {
            Some("STRING")
        } else {
            None
        }
    }

    fn atom_for_target(&self, name: &str) -> Option<Atom> {
        let a = &self.atoms;
        Some(match name {
            "TARGETS" => a.targets,
            "UTF8_STRING" => a.utf8_string,
            "TEXT" => a.text,
            "text/plain;charset=utf-8" => a.text_plain_utf8,
            "text/plain" => a.text_plain,
            "STRING" => XA_STRING,
            "text/uri-list" => a.uri_list,
            crate::clipboard::GNOME_COPIED_FILES => a.gnome_copied_files,
            crate::clipboard::CRABBY_CLIP_TARGET => a.crabby_clip_target,
            _ => return None,
        })
    }

    fn action_atom(&self, action: dnd::DropAction) -> Atom {
        match action {
            dnd::DropAction::Copy => self.atoms.xdnd_action_copy,
            dnd::DropAction::Move => self.atoms.xdnd_action_move,
            dnd::DropAction::Link => self.atoms.xdnd_action_link,
            dnd::DropAction::Ask => self.atoms.xdnd_action_ask,
            dnd::DropAction::Private => self.atoms.xdnd_action_private,
        }
    }

    fn action_for_atom(&self, atom: Atom) -> Option<dnd::DropAction> {
        let a = &self.atoms;
        if atom == a.xdnd_action_copy {
            Some(dnd::DropAction::Copy)
        } else if atom == a.xdnd_action_move {
            Some(dnd::DropAction::Move)
        } else if atom == a.xdnd_action_link {
            Some(dnd::DropAction::Link)
        } else if atom == a.xdnd_action_ask {
            Some(dnd::DropAction::Ask)
        } else if atom == a.xdnd_action_private {
            Some(dnd::DropAction::Private)
        } else {
            None
        }
    }

    /// TARGETS list for a selection we own, if we own it. File
    /// ownership advertises every file target (GNOME, uri-list,
    /// marker, plain text); text ownership only the text targets.
    fn offered_targets(&self, selection: Atom) -> Option<Vec<Atom>> {
        let a = &self.atoms;
        let owned = if selection == a.clipboard && self.clipboard.owns() {
            Some(&self.clipboard)
        } else if selection == XA_PRIMARY && self.primary.owns() {
            Some(&self.primary)
        } else {
            None
        };
        if let Some(owned) = owned {
            let atoms: Vec<Atom> = owned
                .targets()
                .iter()
                .filter_map(|name| self.atom_for_target(name))
                .collect();
            return Some(atoms);
        }
        if selection == a.xdnd_selection && !self.drag_paths.is_empty() {
            return Some(vec![a.targets, a.uri_list, a.text_plain_utf8, a.text_plain]);
        }
        None
    }

    /// Bytes to serve for (selection, target), if we own the selection
    /// and support the target.
    fn serve_bytes(&self, selection: Atom, target: Atom) -> Option<Vec<u8>> {
        let a = &self.atoms;
        if selection == a.xdnd_selection && !self.drag_paths.is_empty() {
            if target == a.uri_list {
                return Some(dnd::encode_uri_list(&self.drag_paths).into_bytes());
            }
            if target == a.text_plain || target == a.text_plain_utf8 {
                let text = self
                    .drag_paths
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join("\n");
                return Some(text.into_bytes());
            }
            return None;
        }
        let owned = if selection == a.clipboard {
            &self.clipboard
        } else if selection == XA_PRIMARY {
            &self.primary
        } else {
            return None;
        };
        owned.serve(self.target_name(target)?)
    }

    fn serve_selection_request(&mut self, req: XSelectionRequestEvent) {
        unsafe {
            let property = if req.property == 0 {
                req.target
            } else {
                req.property
            };
            let mut ok = false;
            if req.target == self.atoms.targets {
                if let Some(offered) = self.offered_targets(req.selection) {
                    XChangeProperty(
                        self.display,
                        req.requestor,
                        property,
                        XA_ATOM,
                        32,
                        PROP_MODE_REPLACE,
                        offered.as_ptr() as *const u8,
                        offered.len() as c_int,
                    );
                    ok = true;
                }
            } else if let Some(bytes) = self.serve_bytes(req.selection, req.target) {
                if bytes.len() > INCR_THRESHOLD {
                    // INCR: announce type INCR + total size, then feed
                    // chunks as the requestor deletes the property.
                    let total = bytes.len() as u32;
                    XChangeProperty(
                        self.display,
                        req.requestor,
                        property,
                        self.atoms.incr,
                        32,
                        PROP_MODE_REPLACE,
                        &total as *const u32 as *const u8,
                        1,
                    );
                    // Watch for the requestor deleting the property.
                    // (Per-client mask: this doesn't disturb theirs. For
                    // our own window keep the full event mask.)
                    let mask = if req.requestor == self.window {
                        EVENT_MASK
                    } else {
                        1 << 22 // PropertyChangeMask
                    };
                    XSelectInput(self.display, req.requestor, mask);
                    // Bound concurrent INCR sends (each holds a full
                    // copy of the payload); a requestor flooding
                    // SelectionRequests must not pin unbounded memory.
                    self.incr_sends
                        .retain(|s| !(s.requestor == req.requestor && s.property == property));
                    if self.incr_sends.len() >= 16 {
                        self.incr_sends.remove(0);
                    }
                    self.incr_sends.push(IncrSend {
                        requestor: req.requestor,
                        property,
                        target: req.target,
                        sender: IncrSender::new(bytes),
                        started: Instant::now(),
                    });
                    ok = true;
                } else {
                    XChangeProperty(
                        self.display,
                        req.requestor,
                        property,
                        req.target,
                        8,
                        PROP_MODE_REPLACE,
                        bytes.as_ptr(),
                        bytes.len() as c_int,
                    );
                    ok = true;
                }
            }
            let mut notify = XEvent { pad: [0; 24] };
            notify.selection = XSelectionEvent {
                kind: SELECTION_NOTIFY,
                serial: 0,
                send_event: 1,
                display: self.display,
                requestor: req.requestor,
                selection: req.selection,
                target: req.target,
                property: if ok { property } else { 0 },
                time: req.time,
            };
            XSendEvent(self.display, req.requestor, 0, 0, &mut notify);
            XFlush(self.display);
        }
    }

    /// A requestor deleted an INCR property: feed the next chunk.
    fn incr_send_step(&mut self, requestor: XID, property: Atom) {
        let Some(index) = self
            .incr_sends
            .iter()
            .position(|s| s.requestor == requestor && s.property == property)
        else {
            return;
        };
        let send = &mut self.incr_sends[index];
        // Copy the chunk out so the borrow ends before the FFI call.
        let chunk = send.sender.next_chunk().map(|c| c.to_vec());
        let done = send.sender.is_done();
        if let Some(chunk) = &chunk {
            unsafe {
                XChangeProperty(
                    self.display,
                    requestor,
                    property,
                    send.target,
                    8,
                    PROP_MODE_REPLACE,
                    chunk.as_ptr(),
                    chunk.len() as c_int,
                );
                XFlush(self.display);
            }
        }
        if done || chunk.is_none() {
            self.incr_sends.remove(index);
        }
    }

    /// Read (and delete) a property on our window: (type, bytes).
    fn read_property(&self, property: Atom) -> Option<(Atom, Vec<u8>)> {
        unsafe {
            let mut actual_type: Atom = 0;
            let mut actual_format: c_int = 0;
            let mut nitems: c_ulong = 0;
            let mut bytes_after: c_ulong = 0;
            let mut prop: *mut u8 = ptr::null_mut();
            let rc = XGetWindowProperty(
                self.display,
                self.window,
                property,
                0,
                1 << 22, // 16 MiB in 32-bit units; bigger must come via INCR
                1,
                0,
                &mut actual_type,
                &mut actual_format,
                &mut nitems,
                &mut bytes_after,
                &mut prop,
            );
            if rc != 0 || actual_type == 0 {
                if !prop.is_null() {
                    XFree(prop as *mut c_void);
                }
                return None;
            }
            // Xlib returns format-32 data as an array of long.
            let unit = match actual_format {
                32 => std::mem::size_of::<c_long>(),
                16 => 2,
                8 => 1,
                _ => {
                    if !prop.is_null() {
                        XFree(prop as *mut c_void);
                    }
                    return None;
                }
            };
            // bytes_after > 0 means we truncated the property:
            // delivering a prefix as the whole paste/drop is worse
            // than delivering nothing. Checked length, capped.
            let Some(len) = (nitems as usize).checked_mul(unit) else {
                if !prop.is_null() {
                    XFree(prop as *mut c_void);
                }
                return None;
            };
            if bytes_after > 0 || len > crate::clipboard::MAX_CLIPBOARD_BYTES {
                if !prop.is_null() {
                    XFree(prop as *mut c_void);
                }
                return None;
            }
            let data = if prop.is_null() || len == 0 {
                Vec::new()
            } else {
                std::slice::from_raw_parts(prop, len).to_vec()
            };
            if !prop.is_null() {
                XFree(prop as *mut c_void);
            }
            Some((actual_type, data))
        }
    }

    /// Read a property on another window without deleting it (XdndAware,
    /// XdndTypeList). Returns (type, format, raw bytes).
    fn read_foreign_property(
        &self,
        window: XID,
        property: Atom,
        req_type: Atom,
    ) -> Option<(Atom, c_int, Vec<u8>)> {
        unsafe {
            let mut actual_type: Atom = 0;
            let mut actual_format: c_int = 0;
            let mut nitems: c_ulong = 0;
            let mut bytes_after: c_ulong = 0;
            let mut prop: *mut u8 = ptr::null_mut();
            let rc = XGetWindowProperty(
                self.display,
                window,
                property,
                0,
                1024,
                0,
                req_type,
                &mut actual_type,
                &mut actual_format,
                &mut nitems,
                &mut bytes_after,
                &mut prop,
            );
            if rc != 0 || actual_type == 0 {
                if !prop.is_null() {
                    XFree(prop as *mut c_void);
                }
                return None;
            }
            // Xlib returns format-32 data as an array of long.
            let unit = match actual_format {
                32 => std::mem::size_of::<c_long>(),
                16 => 2,
                8 => 1,
                _ => {
                    if !prop.is_null() {
                        XFree(prop as *mut c_void);
                    }
                    return None;
                }
            };
            // bytes_after > 0 means we truncated the property:
            // delivering a prefix as the whole paste/drop is worse
            // than delivering nothing. Checked length, capped.
            let Some(len) = (nitems as usize).checked_mul(unit) else {
                if !prop.is_null() {
                    XFree(prop as *mut c_void);
                }
                return None;
            };
            if bytes_after > 0 || len > crate::clipboard::MAX_CLIPBOARD_BYTES {
                if !prop.is_null() {
                    XFree(prop as *mut c_void);
                }
                return None;
            }
            let data = if prop.is_null() || len == 0 {
                Vec::new()
            } else {
                std::slice::from_raw_parts(prop, len).to_vec()
            };
            if !prop.is_null() {
                XFree(prop as *mut c_void);
            }
            Some((actual_type, actual_format, data))
        }
    }

    /// Ask the owner of `selection` to convert to `target`, delivering
    /// the result according to `kind` (INCR handled transparently).
    fn convert_selection(
        &mut self,
        selection: Atom,
        target: Atom,
        kind: PendingKind,
        time: c_ulong,
    ) {
        self.convert_selection_with_fallbacks(selection, target, kind, time, Vec::new());
    }

    fn convert_selection_with_fallbacks(
        &mut self,
        selection: Atom,
        target: Atom,
        kind: PendingKind,
        time: c_ulong,
        fallbacks: Vec<Atom>,
    ) {
        let property = match kind {
            PendingKind::Text if selection == XA_PRIMARY => self.atoms.crabby_primary,
            PendingKind::Drop => self.atoms.crabby_drop,
            _ => self.atoms.crabby_clipboard,
        };
        self.pending.retain(|p| p.selection != selection);
        self.pending.push(PendingRequest {
            selection,
            property,
            kind,
            incr: None,
            fallbacks,
        });
        unsafe {
            XConvertSelection(self.display, selection, target, property, self.window, time);
            XFlush(self.display);
        }
    }

    /// A selection conversion finished (or failed with empty bytes).
    fn deliver_selection(&mut self, kind: PendingKind, bytes: Vec<u8>) {
        match kind {
            PendingKind::Text => {
                crate::push_bounded(
                    &mut self.queue,
                    Event::PasteText(String::from_utf8_lossy(&bytes).into_owned()),
                );
            }
            PendingKind::Image => {
                crate::push_bounded(
                    &mut self.queue,
                    Event::PasteImage {
                        mime: "image/png".into(),
                        bytes,
                    },
                );
            }
            PendingKind::Drop => {
                let text = String::from_utf8_lossy(&bytes);
                let paths = dnd::parse_uri_list(&text);
                let (x, y) = self.xdnd_drop_pos;
                let success = !paths.is_empty();
                let action = self.xdnd_action;
                crate::push_bounded(
                    &mut self.queue,
                    Event::DropFiles {
                        paths,
                        x,
                        y,
                        action,
                        // XDND Move: the source deletes the
                        // originals after XdndFinished(Move).
                        source_deletes: action == Some(dnd::DropAction::Move),
                    },
                );
                if self.xdnd_source != 0 {
                    // Hold XdndFinished until the app confirms
                    // its drop plan: reporting Move makes the
                    // source delete the originals, so a rejected
                    // plan must be able to report failure.
                    self.pending_xdnd_finish =
                        Some((self.xdnd_source, action, success, Instant::now()));
                    self.xdnd_source = 0;
                    self.xdnd_action = None;
                    self.xdnd_offered.clear();
                }
            }
        }
    }

    fn on_selection_notify(&mut self, sel: XSelectionEvent) {
        let Some(index) = self
            .pending
            .iter()
            .position(|p| p.selection == sel.selection)
        else {
            return;
        };
        if sel.property == 0 {
            // Conversion refused: try the next fallback target
            // (file paste walks GNOME -> uri-list -> UTF8 ->
            // STRING; plain text walks UTF8 -> STRING).
            let pending = &mut self.pending[index];
            if !pending.fallbacks.is_empty() {
                let next = pending.fallbacks.remove(0);
                let (selection, property) = (pending.selection, pending.property);
                unsafe {
                    XConvertSelection(
                        self.display,
                        selection,
                        next,
                        property,
                        self.window,
                        CURRENT_TIME,
                    );
                    XFlush(self.display);
                }
            } else {
                let pending = self.pending.remove(index);
                self.deliver_selection(pending.kind, Vec::new());
            }
            return;
        }
        let property = sel.property;
        match self.read_property(property) {
            Some((ty, bytes)) if ty == self.atoms.incr => {
                // INCR announced; deleting the property (read_property
                // already did) tells the owner to start sending chunks.
                // The property holds the announced total (format-32);
                // enforce it so over/under-delivery fails honestly.
                let total = if bytes.len() >= std::mem::size_of::<c_long>() {
                    let mut raw = [0u8; 8];
                    raw[..std::mem::size_of::<c_long>()]
                        .copy_from_slice(&bytes[..std::mem::size_of::<c_long>()]);
                    Some(c_long::from_ne_bytes(raw))
                } else {
                    None
                };
                match total {
                    Some(total) if total >= 0 => {
                        self.pending[index].incr =
                            Some(IncrReceiver::with_expected_total(total as usize));
                        self.pending[index].property = property;
                    }
                    _ => {
                        let pending = self.pending.remove(index);
                        self.deliver_selection(pending.kind, Vec::new());
                    }
                }
            }
            Some((_ty, bytes)) => {
                let pending = self.pending.remove(index);
                self.deliver_selection(pending.kind, bytes);
            }
            None => {
                let pending = self.pending.remove(index);
                self.deliver_selection(pending.kind, Vec::new());
            }
        }
    }

    fn on_property_notify(&mut self, ev: XPropertyEvent) {
        if ev.state == PROP_DELETE {
            self.incr_send_step(ev.window, ev.atom);
            return;
        }
        if ev.state != PROP_NEW_VALUE || ev.window != self.window {
            return;
        }
        // INCR chunk arriving on our property.
        let Some(index) = self
            .pending
            .iter()
            .position(|p| p.incr.is_some() && p.property == ev.atom)
        else {
            return;
        };
        let Some((_ty, chunk)) = self.read_property(ev.atom) else {
            return;
        };
        let done = self.pending[index]
            .incr
            .as_mut()
            .map(|r| r.push(&chunk))
            .unwrap_or(true);
        if done {
            let pending = self.pending.remove(index);
            let bytes = pending.incr.map(|r| r.into_data()).unwrap_or_default();
            self.deliver_selection(pending.kind, bytes);
        }
    }

    /// Publish the stored minimum size as `WM_NORMAL_HINTS`
    /// (device pixels at the current scale). No-op until
    /// `set_min_size` was called.
    fn apply_min_size_hints(&self) {
        let Some((width, height)) = self.min_size else {
            return;
        };
        let (pw, ph) = self.scale.physical_size(width, height);
        let hints = wm_normal_hints_min_size(pw, ph);
        unsafe {
            XChangeProperty(
                self.display,
                self.window,
                XA_WM_NORMAL_HINTS,
                XA_WM_SIZE_HINTS,
                32,
                PROP_MODE_REPLACE,
                hints.as_ptr() as *const u8,
                hints.len() as c_int,
            );
            XFlush(self.display);
        }
    }

    /// `Xft.dpi` changed (display scale setting): adopt the new
    /// scale, resize the X window so the *logical* size stays the
    /// same, and tell the app.
    fn on_scale_maybe_changed(&mut self) {
        if foundation::env_scale_override().is_some() {
            return; // explicit override wins over the desktop setting
        }
        let Some(resources) = read_resource_manager(self.display, self.root) else {
            return;
        };
        let Some(scale) = parse_xft_dpi(&resources).map(ScaleFactor::new) else {
            return;
        };
        if (scale.get() - self.scale.get()).abs() < 0.001 {
            return;
        }
        self.scale = scale;
        let (pw, ph) = scale.physical_size(self.width, self.height);
        self.phys_width = pw;
        self.phys_height = ph;
        unsafe {
            XResizeWindow(self.display, self.window, pw, ph);
            XFlush(self.display);
        }
        // The minimum-size hint is in device pixels: republish
        // it at the new scale so the logical minimum holds.
        self.apply_min_size_hints();
        crate::push_bounded(&mut self.queue, Event::ScaleChanged { scale: scale.get() });
        crate::push_bounded(
            &mut self.queue,
            Event::Resize {
                width: self.width,
                height: self.height,
            },
        );
    }

    fn root_to_window(&self, root_x: i32, root_y: i32) -> (i32, i32) {
        unsafe {
            let (mut wx, mut wy, mut child): (c_int, c_int, XID) = (root_x, root_y, 0);
            XTranslateCoordinates(
                self.display,
                self.root,
                self.window,
                root_x,
                root_y,
                &mut wx,
                &mut wy,
                &mut child,
            );
            (wx, wy)
        }
    }

    fn send_client(&self, dest: XID, message_type: Atom, data: [c_long; 5]) {
        unsafe {
            let mut ev = XEvent { pad: [0; 24] };
            ev.client = XClientMessageEvent {
                kind: CLIENT_MESSAGE,
                serial: 0,
                send_event: 1,
                display: self.display,
                window: dest,
                message_type,
                format: 32,
                data,
            };
            XSendEvent(self.display, dest, 0, 0, &mut ev);
            XFlush(self.display);
        }
    }

    fn drain(&mut self) {
        unsafe {
            while XPending(self.display) > 0 {
                let mut ev = XEvent { pad: [0; 24] };
                XNextEvent(self.display, &mut ev);
                self.translate(&mut ev);
            }
        }
    }

    fn translate(&mut self, ev: &mut XEvent) {
        unsafe {
            // The input method gets first look at every event; when
            // it consumes one (composition keystrokes), preedit
            // callbacks have queued the update and the raw key must
            // not also reach the app.
            let is_key = ev.kind == KEY_PRESS || ev.kind == KEY_RELEASE;
            if !self.xic.is_null()
                && (self.text_input_rect.is_some() || !is_key)
                && XFilterEvent(ev, self.window) != 0
            {
                self.drain_ime_queue();
                return;
            }
            match ev.kind {
                KEY_PRESS | KEY_RELEASE => {
                    let pressed = ev.kind == KEY_PRESS;
                    let modifiers = modifiers_from_state(ev.key.state);
                    let mut buf = [0 as c_char; 64];
                    let mut keysym: c_ulong = 0;
                    // With an input context, Xutf8LookupString runs
                    // the IME: committed text comes back here,
                    // composition via the preedit callbacks. Without
                    // one, XLookupString + XComposeStatus runs the
                    // locale compose sequences.
                    let (n, lookup_status) =
                        if !self.xic.is_null() && self.text_input_rect.is_some() && pressed {
                            let mut status: c_int = X_LOOKUP_NONE;
                            let n = Xutf8LookupString(
                                self.xic,
                                &mut ev.key,
                                buf.as_mut_ptr(),
                                64,
                                &mut keysym,
                                &mut status,
                            );
                            self.drain_ime_queue();
                            (n, status)
                        } else {
                            let n = XLookupString(
                                &mut ev.key,
                                buf.as_mut_ptr(),
                                64,
                                &mut keysym,
                                &mut self.compose_status,
                            );
                            (n, X_LOOKUP_BOTH)
                        };
                    if keysym == 0 {
                        // Xutf8LookupString reports no keysym for
                        // dead keys it does not compose; recover it
                        // so the dead-key fallback below can run.
                        keysym = XLookupKeysym(&mut ev.key, if modifiers.shift { 1 } else { 0 });
                    }
                    let text = if pressed
                        && n > 0
                        && lookup_status != X_LOOKUP_KEYSYM
                        && lookup_status != X_LOOKUP_NONE
                        && !modifiers.ctrl
                        && !modifiers.alt
                    {
                        let bytes: Vec<u8> = buf[..n as usize].iter().map(|&b| b as u8).collect();
                        String::from_utf8(bytes)
                            .ok()
                            .filter(|s| !s.is_empty() && s.chars().all(|c| !c.is_control()))
                    } else {
                        None
                    };
                    // Dead keys: when neither the IM nor locale
                    // compose produced text, run our own compose
                    // table and show the accent as preedit.
                    if pressed && text.is_none() && !modifiers.ctrl && !modifiers.alt {
                        if let Some(dead) = DeadKey::from_x11_keysym(keysym as u64) {
                            match self.compose.dead_key(dead) {
                                ComposeOutcome::Pending(comp) => {
                                    crate::push_bounded(
                                        &mut self.queue,
                                        Event::Preedit(Some(comp)),
                                    );
                                }
                                ComposeOutcome::Commit(s) => {
                                    crate::push_bounded(&mut self.queue, Event::Preedit(None));
                                    crate::push_bounded(&mut self.queue, Event::Text(s));
                                }
                                ComposeOutcome::Pass(_) => {}
                            }
                            return;
                        }
                    }
                    crate::push_bounded(
                        &mut self.queue,
                        Event::Key {
                            key: key_from_keysym(keysym),
                            pressed,
                            modifiers,
                        },
                    );
                    if let Some(s) = text {
                        // A pending dead key + this text: locale
                        // compose already combined them when it
                        // could; if our fallback is composing, the
                        // text is the raw second character.
                        if self.compose.is_composing() && s.chars().count() == 1 {
                            match self.compose.character(s.chars().next().unwrap()) {
                                ComposeOutcome::Commit(composed) => {
                                    crate::push_bounded(&mut self.queue, Event::Preedit(None));
                                    crate::push_bounded(&mut self.queue, Event::Text(composed));
                                }
                                _ => {
                                    crate::push_bounded(&mut self.queue, Event::Text(s));
                                }
                            }
                        } else {
                            crate::push_bounded(&mut self.queue, Event::Text(s));
                        }
                    } else if pressed && self.compose.is_composing() {
                        // Non-text key (Escape, arrows…) cancels a
                        // pending dead key.
                        if matches!(
                            key_from_keysym(keysym),
                            Key::Escape | Key::Enter | Key::Tab | Key::Backspace
                        ) {
                            self.compose.cancel();
                            crate::push_bounded(&mut self.queue, Event::Preedit(None));
                        }
                    }
                }
                BUTTON_PRESS | BUTTON_RELEASE => {
                    let b = ev.button;
                    let modifiers = modifiers_from_state(b.state);
                    match b.button {
                        4..=7 => {
                            if ev.kind == BUTTON_PRESS {
                                let (dx, dy) = match b.button {
                                    4 => (0.0, -1.0),
                                    5 => (0.0, 1.0),
                                    6 => (-1.0, 0.0),
                                    _ => (1.0, 0.0),
                                };
                                let (x, y) = self.scale.point_to_logical_i32(b.x, b.y);
                                crate::push_bounded(
                                    &mut self.queue,
                                    Event::Wheel {
                                        x,
                                        y,
                                        delta_x: dx,
                                        delta_y: dy,
                                        modifiers,
                                    },
                                );
                            }
                        }
                        _ => {
                            let button = match b.button {
                                1 => MouseButton::Left,
                                2 => MouseButton::Middle,
                                3 => MouseButton::Right,
                                other => MouseButton::Other(other as u8),
                            };
                            let (x, y) = self.scale.point_to_logical_i32(b.x, b.y);
                            let e = if ev.kind == BUTTON_PRESS {
                                Event::MouseDown {
                                    x,
                                    y,
                                    button,
                                    modifiers,
                                }
                            } else {
                                Event::MouseUp {
                                    x,
                                    y,
                                    button,
                                    modifiers,
                                }
                            };
                            crate::push_bounded(&mut self.queue, e);
                        }
                    }
                }
                MOTION_NOTIFY => {
                    let m = ev.motion;
                    let (x, y) = self.scale.point_to_logical_i32(m.x, m.y);
                    crate::push_bounded(
                        &mut self.queue,
                        Event::MouseMove {
                            x,
                            y,
                            modifiers: modifiers_from_state(m.state),
                        },
                    );
                }
                CONFIGURE_NOTIFY => {
                    let c = ev.configure;
                    let (pw, ph) = (c.width.max(1) as u32, c.height.max(1) as u32);
                    self.phys_width = pw;
                    self.phys_height = ph;
                    let (w, h) = self.scale.logical_size(pw, ph);
                    if (w, h) != (self.width, self.height) {
                        self.width = w;
                        self.height = h;
                        crate::push_bounded(
                            &mut self.queue,
                            Event::Resize {
                                width: w,
                                height: h,
                            },
                        );
                    }
                }
                EXPOSE => {
                    crate::push_bounded(
                        &mut self.queue,
                        Event::Resize {
                            width: self.width,
                            height: self.height,
                        },
                    );
                }
                FOCUS_IN => {
                    if !self.xic.is_null() && self.text_input_rect.is_some() {
                        XSetICFocus(self.xic);
                    }
                    crate::push_bounded(&mut self.queue, Event::Focus(true));
                }
                FOCUS_OUT => {
                    if !self.xic.is_null() {
                        XUnsetICFocus(self.xic);
                        // Commit any pending composition on focus loss.
                        let reset = XmbResetIC(self.xic);
                        if !reset.is_null() {
                            let text = std::ffi::CStr::from_ptr(reset)
                                .to_string_lossy()
                                .into_owned();
                            XFree(reset as *mut c_void);
                            if !text.is_empty() {
                                crate::push_bounded(&mut self.queue, Event::Text(text));
                            }
                        }
                        self.drain_ime_queue();
                    }
                    if self.compose.is_composing() {
                        self.compose.cancel();
                        crate::push_bounded(&mut self.queue, Event::Preedit(None));
                    }
                    crate::push_bounded(&mut self.queue, Event::Focus(false));
                }
                SELECTION_CLEAR => {
                    let selection = ev.selection_clear.selection;
                    if selection == self.atoms.clipboard {
                        self.clipboard.clear();
                    } else if selection == XA_PRIMARY {
                        self.primary.clear();
                    }
                }
                SELECTION_REQUEST => {
                    let req = ev.selection_request;
                    self.serve_selection_request(req);
                }
                SELECTION_NOTIFY => {
                    let sel = ev.selection;
                    self.on_selection_notify(sel);
                }
                PROPERTY_NOTIFY => {
                    let prop = ev.property;
                    if prop.window == self.root && prop.atom == self.atoms.resource_manager {
                        self.on_scale_maybe_changed();
                    } else {
                        self.on_property_notify(prop);
                    }
                }
                LEAVE_NOTIFY => {
                    crate::push_bounded(&mut self.queue, Event::PointerLeave);
                }
                CLIENT_MESSAGE => {
                    let msg = ev.client;
                    if msg.message_type == self.atoms.xdnd_enter {
                        let (source, _version, mut types, has_list) =
                            dnd::parse_xdnd_enter(&msg.data);
                        self.xdnd_source = source;
                        if has_list {
                            // Full type list lives on the source window.
                            if let Some((_ty, _fmt, bytes)) = self.read_foreign_property(
                                source,
                                self.atoms.xdnd_type_list,
                                XA_ATOM,
                            ) {
                                types = bytes
                                    .chunks_exact(8)
                                    .map(|c| u64::from_ne_bytes(c.try_into().unwrap()))
                                    .collect();
                            }
                        }
                        self.xdnd_accept = types.contains(&self.atoms.uri_list);
                        // Offered actions from XdndActionList;
                        // absent list = trust the suggested action
                        // in XdndPosition alone.
                        self.xdnd_offered.clear();
                        self.xdnd_action = None;
                        if let Some((_ty, _fmt, bytes)) =
                            self.read_foreign_property(source, self.atoms.xdnd_action_list, XA_ATOM)
                        {
                            for chunk in bytes.chunks_exact(8) {
                                let atom = u64::from_ne_bytes(chunk.try_into().unwrap());
                                if let Some(action) = self.action_for_atom(atom) {
                                    if !self.xdnd_offered.contains(&action) {
                                        self.xdnd_offered.push(action);
                                    }
                                }
                            }
                        }
                    } else if msg.message_type == self.atoms.xdnd_position {
                        let (root_x, root_y) = dnd::unpack_position(msg.data[2]);
                        let (px, py) = self.root_to_window(root_x, root_y);
                        let (x, y) = self.scale.point_to_logical_i32(px, py);
                        self.xdnd_drop_pos = (x, y);
                        // Negotiate: suggested action is data[4];
                        // live Ctrl/Shift override it, but only
                        // actions the source offered are performed.
                        let suggested = self.action_for_atom(msg.data[4] as Atom);
                        let (mut root_ret, mut child): (XID, XID) = (0, 0);
                        let (mut rx, mut ry, mut wx, mut wy): (c_int, c_int, c_int, c_int) =
                            (0, 0, 0, 0);
                        let mut mask: c_uint = 0;
                        XQueryPointer(
                            self.display,
                            self.root,
                            &mut root_ret,
                            &mut child,
                            &mut rx,
                            &mut ry,
                            &mut wx,
                            &mut wy,
                            &mut mask,
                        );
                        let negotiated = dnd::negotiate_action(
                            suggested,
                            mask & 4 != 0, // ControlMask
                            mask & 1 != 0, // ShiftMask
                        );
                        self.xdnd_action = if self.xdnd_offered.is_empty()
                            || self.xdnd_offered.contains(&negotiated)
                        {
                            Some(negotiated)
                        } else if self.xdnd_offered.contains(&dnd::DropAction::Copy) {
                            Some(dnd::DropAction::Copy)
                        } else {
                            self.xdnd_offered.first().copied()
                        };
                        let accept = self.xdnd_accept && self.xdnd_action.is_some();
                        if self.xdnd_source != 0 {
                            self.send_client(
                                self.xdnd_source,
                                self.atoms.xdnd_status,
                                dnd::xdnd_status_data(
                                    self.window,
                                    accept,
                                    if accept {
                                        self.xdnd_action.map(|a| self.action_atom(a)).unwrap_or(0)
                                    } else {
                                        0
                                    },
                                )
                                .map(|v| v as c_long),
                            );
                        }
                        crate::push_bounded(
                            &mut self.queue,
                            Event::DragOver {
                                x,
                                y,
                                action: self.xdnd_action,
                            },
                        );
                    } else if msg.message_type == self.atoms.xdnd_leave {
                        self.xdnd_source = 0;
                        self.xdnd_action = None;
                        self.xdnd_offered.clear();
                        crate::push_bounded(&mut self.queue, Event::DragLeave);
                    } else if msg.message_type == self.atoms.xdnd_drop {
                        if self.xdnd_accept {
                            self.convert_selection(
                                self.atoms.xdnd_selection,
                                self.atoms.uri_list,
                                PendingKind::Drop,
                                msg.data[2] as c_ulong,
                            );
                        } else if self.xdnd_source != 0 {
                            self.send_client(
                                self.xdnd_source,
                                self.atoms.xdnd_finished,
                                dnd::xdnd_finished_data(self.window, false, 0).map(|v| v as c_long),
                            );
                            self.xdnd_source = 0;
                        }
                    } else if msg.data[0] as Atom == self.wm_delete {
                        crate::push_bounded(&mut self.queue, Event::Close);
                    }
                }
                _ => {}
            }
        }
    }
}

impl X11Window {
    /// Deepest XDND-aware window under the pointer (not our own window),
    /// with the protocol version to speak to it.
    fn xdnd_target_at(&self) -> Option<(XID, u32)> {
        unsafe {
            let mut chain: Vec<XID> = Vec::new();
            let mut win = self.root;
            loop {
                let (mut root_ret, mut child): (XID, XID) = (0, 0);
                let (mut rx, mut ry, mut wx, mut wy): (c_int, c_int, c_int, c_int) = (0, 0, 0, 0);
                let mut mask: c_uint = 0;
                let ok = XQueryPointer(
                    self.display,
                    win,
                    &mut root_ret,
                    &mut child,
                    &mut rx,
                    &mut ry,
                    &mut wx,
                    &mut wy,
                    &mut mask,
                );
                if ok == 0 || child == 0 {
                    break;
                }
                chain.push(child);
                win = child;
                if chain.len() > 64 {
                    break;
                }
            }
            if chain.contains(&self.window) {
                return None; // over ourselves: internal drag territory
            }
            for &candidate in chain.iter().rev() {
                if let Some((_ty, _fmt, bytes)) =
                    self.read_foreign_property(candidate, self.atoms.xdnd_aware, XA_ATOM)
                {
                    if bytes.len() >= 8 {
                        let version = u64::from_ne_bytes(bytes[..8].try_into().unwrap()) as u32;
                        if version >= 1 {
                            return Some((candidate, version.min(dnd::XDND_VERSION)));
                        }
                    }
                }
            }
            None
        }
    }

    /// Modal XDND drag source: grab the pointer, track the target window
    /// under it (XdndEnter/Position/Leave), drop on button release, and
    /// serve XdndSelection until XdndFinished. The button is already
    /// held when this is called (pointer just left our window).
    fn run_file_drag(&mut self, paths: &[PathBuf]) -> dnd::DragStartOutcome {
        if paths.is_empty() {
            return dnd::DragStartOutcome::Rejected {
                reason: "nothing to drag",
            };
        }
        // Flush stale input (e.g. the motion that preceded the button
        // press) into the app queue, then confirm the button is still
        // held; otherwise there is no drag to take over.
        self.drain();
        let button_held = unsafe {
            let (mut root_ret, mut child): (XID, XID) = (0, 0);
            let (mut rx, mut ry, mut wx, mut wy): (c_int, c_int, c_int, c_int) = (0, 0, 0, 0);
            let mut mask: c_uint = 0;
            XQueryPointer(
                self.display,
                self.root,
                &mut root_ret,
                &mut child,
                &mut rx,
                &mut ry,
                &mut wx,
                &mut wy,
                &mut mask,
            ) != 0
                && mask & (1 << 8) != 0 // Button1Mask
        };
        if !button_held {
            return dnd::DragStartOutcome::Rejected {
                reason: "pointer button already released",
            };
        }
        self.drag_paths = paths.iter().take(dnd::MAX_DROP_PATHS).cloned().collect();
        let type_atoms = [
            self.atoms.uri_list,
            self.atoms.text_plain_utf8,
            self.atoms.text_plain,
        ];
        let action_atoms = [self.atoms.xdnd_action_copy];
        unsafe {
            XChangeProperty(
                self.display,
                self.window,
                self.atoms.xdnd_type_list,
                XA_ATOM,
                32,
                PROP_MODE_REPLACE,
                type_atoms.as_ptr() as *const u8,
                type_atoms.len() as c_int,
            );
            XChangeProperty(
                self.display,
                self.window,
                self.atoms.xdnd_action_list,
                XA_ATOM,
                32,
                PROP_MODE_REPLACE,
                action_atoms.as_ptr() as *const u8,
                action_atoms.len() as c_int,
            );
            XSetSelectionOwner(
                self.display,
                self.atoms.xdnd_selection,
                self.window,
                CURRENT_TIME,
            );
            XFlush(self.display);
            if XGetSelectionOwner(self.display, self.atoms.xdnd_selection) != self.window {
                self.drag_paths.clear();
                return dnd::DragStartOutcome::Rejected {
                    reason: "could not own the XdndSelection",
                };
            }
        }
        const GRAB_MASK: c_uint = (1 << 3) | (1 << 6); // ButtonRelease | PointerMotion
        let cursor_accept = unsafe { XCreateFontCursor(self.display, 60) }; // hand2
        let cursor_reject = unsafe { XCreateFontCursor(self.display, 0) }; // X_cursor
        let grabbed = unsafe {
            XGrabPointer(
                self.display,
                self.window,
                0,
                GRAB_MASK,
                GRAB_MODE_ASYNC,
                GRAB_MODE_ASYNC,
                0,
                cursor_reject,
                CURRENT_TIME,
            )
        };
        if grabbed != GRAB_SUCCESS {
            unsafe {
                XFreeCursor(self.display, cursor_accept);
                XFreeCursor(self.display, cursor_reject);
            }
            self.drag_paths.clear();
            return dnd::DragStartOutcome::Rejected {
                reason: "pointer grab refused",
            };
        }

        let mut target: Option<(XID, u32)> = None;
        let mut accepted = false;
        let mut action_atom = self.atoms.xdnd_action_copy;
        let mut awaiting_status = false;
        let mut status_rect: Option<(i32, i32, u32, u32)> = None;
        let mut pointer_root = (0i32, 0i32);
        let mut sent_pos: Option<(i32, i32)> = None;
        let mut last_time: c_ulong = CURRENT_TIME;
        let mut dropped = false;
        let mut finished: Option<bool> = None;
        let deadline = Instant::now() + Duration::from_secs(120);
        let mut drop_deadline: Option<Instant> = None;

        // Initial target/position from the current pointer location.
        unsafe {
            let (mut root_ret, mut child): (XID, XID) = (0, 0);
            let (mut rx, mut ry, mut wx, mut wy): (c_int, c_int, c_int, c_int) = (0, 0, 0, 0);
            let mut mask: c_uint = 0;
            if XQueryPointer(
                self.display,
                self.root,
                &mut root_ret,
                &mut child,
                &mut rx,
                &mut ry,
                &mut wx,
                &mut wy,
                &mut mask,
            ) != 0
            {
                pointer_root = (rx, ry);
            }
        }

        'drag: loop {
            // Target tracking + Position sending.
            if !dropped {
                let new_target = self.xdnd_target_at();
                if new_target.map(|t| t.0) != target.map(|t| t.0) {
                    if let Some((old, _)) = target {
                        self.send_client(
                            old,
                            self.atoms.xdnd_leave,
                            [self.window as c_long, 0, 0, 0, 0],
                        );
                    }
                    target = new_target;
                    accepted = false;
                    awaiting_status = false;
                    status_rect = None;
                    sent_pos = None;
                    if let Some((win, version)) = target {
                        self.send_client(
                            win,
                            self.atoms.xdnd_enter,
                            dnd::xdnd_enter_data(self.window, version, &type_atoms)
                                .map(|v| v as c_long),
                        );
                    }
                    self.update_drag_cursor(GRAB_MASK, accepted, cursor_accept, cursor_reject);
                }
                if let Some((win, _)) = target {
                    let inside_rect = status_rect
                        .map(|(x, y, w, h)| {
                            pointer_root.0 >= x
                                && pointer_root.1 >= y
                                && pointer_root.0 < x + w as i32
                                && pointer_root.1 < y + h as i32
                        })
                        .unwrap_or(false);
                    if sent_pos != Some(pointer_root) && !awaiting_status && !inside_rect {
                        self.send_client(
                            win,
                            self.atoms.xdnd_position,
                            dnd::xdnd_position_data(
                                self.window,
                                pointer_root.0,
                                pointer_root.1,
                                last_time,
                                action_atom,
                            )
                            .map(|v| v as c_long),
                        );
                        sent_pos = Some(pointer_root);
                        awaiting_status = true;
                    }
                }
            }

            if finished.is_some() {
                break;
            }
            if Instant::now() > deadline {
                break;
            }
            if let Some(limit) = drop_deadline {
                if Instant::now() > limit {
                    break;
                }
            }

            // Wait briefly for the next event.
            let mut pfd = PollFd {
                fd: unsafe { XConnectionNumber(self.display) },
                events: 1,
                revents: 0,
            };
            unsafe { poll(&mut pfd, 1, 50) };
            // Prune abandoned INCR sends.
            self.incr_sends
                .retain(|s| s.started.elapsed() < Duration::from_secs(60));

            while unsafe { XPending(self.display) } > 0 {
                let mut ev = XEvent { pad: [0; 24] };
                unsafe { XNextEvent(self.display, &mut ev) };
                match unsafe { ev.kind } {
                    MOTION_NOTIFY => {
                        let m = unsafe { ev.motion };
                        pointer_root = (m.x_root, m.y_root);
                        last_time = m.time;
                        if m.state & (1 << 8) == 0 && !dropped {
                            // Button1 no longer held (release missed): drop.
                            if self.finish_drag_drop(
                                target,
                                accepted,
                                last_time,
                                &mut drop_deadline,
                            ) {
                                dropped = true;
                            } else {
                                break 'drag;
                            }
                        }
                    }
                    BUTTON_RELEASE => {
                        let b = unsafe { ev.button };
                        last_time = b.time;
                        pointer_root = (b.x_root, b.y_root);
                        if b.button == 1 && !dropped {
                            if self.finish_drag_drop(
                                target,
                                accepted,
                                last_time,
                                &mut drop_deadline,
                            ) {
                                dropped = true;
                            } else {
                                break 'drag;
                            }
                        }
                    }
                    KEY_PRESS => {
                        let mut buf = [0 as c_char; 8];
                        let mut keysym: c_ulong = 0;
                        unsafe {
                            XLookupString(
                                &mut ev.key,
                                buf.as_mut_ptr(),
                                8,
                                &mut keysym,
                                ptr::null_mut(),
                            );
                        }
                        if keysym == 0xff1b && !dropped {
                            // Escape cancels.
                            if let Some((win, _)) = target {
                                self.send_client(
                                    win,
                                    self.atoms.xdnd_leave,
                                    [self.window as c_long, 0, 0, 0, 0],
                                );
                            }
                            break 'drag;
                        }
                    }
                    CLIENT_MESSAGE => {
                        let msg = unsafe { ev.client };
                        if msg.message_type == self.atoms.xdnd_status {
                            let status = dnd::parse_xdnd_status(&msg.data);
                            if Some(status.target) == target.map(|t| t.0) {
                                awaiting_status = false;
                                accepted = status.accept;
                                if status.action_atom != 0 {
                                    action_atom = status.action_atom;
                                }
                                status_rect = if status.want_position {
                                    None
                                } else {
                                    Some(status.rect)
                                };
                                self.update_drag_cursor(
                                    GRAB_MASK,
                                    accepted,
                                    cursor_accept,
                                    cursor_reject,
                                );
                            }
                        } else if msg.message_type == self.atoms.xdnd_finished {
                            let (_target, success, _action) = dnd::parse_xdnd_finished(&msg.data);
                            finished = Some(success);
                        } else {
                            self.translate(&mut ev);
                        }
                    }
                    _ => self.translate(&mut ev),
                }
            }
        }

        unsafe {
            XUngrabPointer(self.display, CURRENT_TIME);
            XFreeCursor(self.display, cursor_accept);
            XFreeCursor(self.display, cursor_reject);
            if XGetSelectionOwner(self.display, self.atoms.xdnd_selection) == self.window {
                XSetSelectionOwner(self.display, self.atoms.xdnd_selection, 0, CURRENT_TIME);
            }
            XFlush(self.display);
        }
        self.drag_paths.clear();
        crate::push_bounded(
            &mut self.queue,
            Event::DragFinished {
                accepted: finished.unwrap_or(false),
            },
        );
        dnd::DragStartOutcome::Started {
            protocol: dnd::DragProtocol::Xdnd,
        }
    }

    fn update_drag_cursor(
        &self,
        grab_mask: c_uint,
        accepted: bool,
        cursor_accept: XID,
        cursor_reject: XID,
    ) {
        unsafe {
            XChangeActivePointerGrab(
                self.display,
                grab_mask,
                if accepted {
                    cursor_accept
                } else {
                    cursor_reject
                },
                CURRENT_TIME,
            );
            XFlush(self.display);
        }
    }

    /// Button released: send XdndDrop if a target accepted, else
    /// XdndLeave. Returns true when a drop is in flight (keep serving
    /// the selection until XdndFinished).
    fn finish_drag_drop(
        &mut self,
        target: Option<(XID, u32)>,
        accepted: bool,
        time: c_ulong,
        drop_deadline: &mut Option<Instant>,
    ) -> bool {
        match target {
            Some((win, _)) if accepted => {
                self.send_client(
                    win,
                    self.atoms.xdnd_drop,
                    dnd::xdnd_drop_data(self.window, time).map(|v| v as c_long),
                );
                *drop_deadline = Some(Instant::now() + Duration::from_secs(5));
                true
            }
            Some((win, _)) => {
                self.send_client(
                    win,
                    self.atoms.xdnd_leave,
                    [self.window as c_long, 0, 0, 0, 0],
                );
                false
            }
            None => false,
        }
    }
}

impl Window for X11Window {
    fn native_handle(&self) -> Option<crate::NativeHandle> {
        Some(crate::NativeHandle::Xlib {
            display: self.display as *mut std::ffi::c_void,
            window: self.window,
        })
    }

    fn next_event(&mut self, timeout: Duration) -> Option<Event> {
        // Legacy consumers that never confirm a drop get the old
        // behavior (accept) after a grace period.
        if self
            .pending_xdnd_finish
            .as_ref()
            .is_some_and(|(_, _, _, at)| at.elapsed() > Duration::from_secs(2))
        {
            self.confirm_external_drop(true);
        }
        // Abandon INCR sends whose requestor went away.
        self.incr_sends
            .retain(|s| s.started.elapsed() < Duration::from_secs(60));
        self.drain();
        if self.queue.is_empty() {
            let mut pfd = PollFd {
                fd: unsafe { XConnectionNumber(self.display) },
                events: 1, // POLLIN
                revents: 0,
            };
            let ms = timeout.as_millis().min(i32::MAX as u128) as c_int;
            unsafe { poll(&mut pfd, 1, ms) };
            self.drain();
        }
        self.queue.pop_front()
    }

    fn present(&mut self, framebuffer: &[u32], width: u32, height: u32) {
        self.present_region(framebuffer, width, height, (0, 0, width, height));
    }

    fn present_region(
        &mut self,
        framebuffer: &[u32],
        width: u32,
        height: u32,
        region: (u32, u32, u32, u32),
    ) {
        if crate::framebuffer_pixels(width, height, framebuffer.len()).is_none()
            || width.checked_mul(4).is_none_or(|s| s > i32::MAX as u32)
        {
            return;
        }
        // Clamp the damage region to the frame.
        let rx = region.0.min(width);
        let ry = region.1.min(height);
        let rw = region.2.min(width - rx);
        let rh = region.3.min(height - ry);
        if rw == 0 || rh == 0 {
            return;
        }
        unsafe {
            if self.image.is_null() || (self.image_w, self.image_h) != (width, height) {
                if !self.image.is_null() {
                    (*self.image).data = ptr::null_mut(); // buffer owned by us
                    XDestroyImage(self.image);
                }
                self.buffer = vec![0; (width as usize) * (height as usize)];
                self.image = XCreateImage(
                    self.display,
                    XDefaultVisual(self.display, self.screen),
                    XDefaultDepth(self.display, self.screen) as c_uint,
                    2, // ZPixmap
                    0,
                    self.buffer.as_mut_ptr() as *mut c_char,
                    width,
                    height,
                    32,
                    (width * 4) as c_int,
                );
                self.image_w = width;
                self.image_h = height;
                if self.image.is_null() {
                    return;
                }
            }
            // Copy only the damaged rows into the XImage buffer;
            // XPutImage then sends just that sub-rectangle.
            for row in ry..ry + rh {
                let src = (row as usize) * (width as usize) + rx as usize;
                self.buffer[src..src + rw as usize]
                    .copy_from_slice(&framebuffer[src..src + rw as usize]);
            }
            (*self.image).data = self.buffer.as_mut_ptr() as *mut c_char;
            XPutImage(
                self.display,
                self.window,
                self.gc,
                self.image,
                rx as c_int,
                ry as c_int,
                rx as c_int,
                ry as c_int,
                rw,
                rh,
            );
            XFlush(self.display);
        }
    }

    fn set_title(&mut self, title: &str) {
        // EWMH _NET_WM_NAME is UTF8_STRING; legacy WM_NAME is
        // Latin-1 (STRING). XStoreName alone stored our UTF-8
        // bytes as Latin-1, so "zelenin \u{2014} CrabbyFiles"
        // showed as mojibake on Arch (issue #1). Set both, with a
        // transliterated Latin-1 fallback for old WMs.
        let clean = crate::sanitize_window_title(title);
        let latin1 = latin1_title(&clean);
        unsafe {
            for (property, ty, bytes) in [
                (
                    self.atom("_NET_WM_NAME"),
                    self.atoms.utf8_string,
                    clean.as_bytes(),
                ),
                (XA_WM_NAME, XA_STRING, latin1.as_slice()),
                (
                    self.atom("_NET_WM_ICON_NAME"),
                    self.atoms.utf8_string,
                    clean.as_bytes(),
                ),
                (XA_WM_ICON_NAME, XA_STRING, latin1.as_slice()),
            ] {
                XChangeProperty(
                    self.display,
                    self.window,
                    property,
                    ty,
                    8,
                    PROP_MODE_REPLACE,
                    bytes.as_ptr(),
                    bytes.len() as c_int,
                );
            }
            XFlush(self.display);
        }
    }

    fn set_min_size(&mut self, width: u32, height: u32) {
        // ICCCM WM_NORMAL_HINTS PMinSize: the WM refuses to
        // shrink the client below this (device pixels at the
        // current scale; republished on scale change).
        self.min_size = Some((width.max(1), height.max(1)));
        self.apply_min_size_hints();
    }

    fn focus(&mut self) {
        // EWMH _NET_ACTIVE_WINDOW to the root window is the
        // polite ask (the WM un-minimizes, switches workspace,
        // and focuses, subject to its focus-stealing policy);
        // map/raise/set-focus cover WMs without EWMH. Source
        // indication 1 = application, timestamp CurrentTime.
        let net_active = self.atom("_NET_ACTIVE_WINDOW");
        unsafe {
            XMapWindow(self.display, self.window);
            XRaiseWindow(self.display, self.window);
            let mut event = XEvent { pad: [0; 24] };
            event.client = XClientMessageEvent {
                kind: CLIENT_MESSAGE,
                serial: 0,
                send_event: 1,
                display: self.display,
                window: self.window,
                message_type: net_active,
                format: 32,
                data: [1, 0, 0, 0, 0],
            };
            // SubstructureRedirectMask | SubstructureNotifyMask.
            XSendEvent(
                self.display,
                self.root,
                0,
                (1 << 20) | (1 << 19),
                &mut event,
            );
            // RevertToParent = 2, CurrentTime = 0.
            XSetInputFocus(self.display, self.window, 2, 0);
            XFlush(self.display);
        }
    }

    fn size(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    fn scale_factor(&self) -> f32 {
        self.scale.get()
    }

    fn set_text_input_rect(&mut self, rect: Option<(f32, f32, f32, f32)>) {
        if rect == self.text_input_rect {
            return;
        }
        let was_active = self.text_input_rect.is_some();
        self.text_input_rect = rect;
        unsafe {
            if self.xic.is_null() {
                return;
            }
            match rect {
                Some((x, y, _w, h)) => {
                    if !was_active {
                        XSetICFocus(self.xic);
                    }
                    if self.xim_spot {
                        // Spot = caret baseline, device pixels.
                        let spot = XPoint {
                            x: (x * self.scale.get()) as i16,
                            y: ((y + h) * self.scale.get()) as i16,
                        };
                        let n_spot = CString::new("spotLocation").unwrap();
                        let n_preedit = CString::new("preeditAttributes").unwrap();
                        let nested =
                            XVaCreateNestedList(0, n_spot.as_ptr(), &spot, ptr::null::<c_char>());
                        if !nested.is_null() {
                            XSetICValues(
                                self.xic,
                                n_preedit.as_ptr(),
                                nested,
                                ptr::null::<c_char>(),
                            );
                            XFree(nested);
                        }
                    }
                }
                None => {
                    XUnsetICFocus(self.xic);
                }
            }
        }
    }

    fn set_cursor(&mut self, shape: CursorShape) {
        unsafe {
            let cursor = XCreateFontCursor(self.display, shape.x11_font_cursor());
            if cursor != 0 {
                XDefineCursor(self.display, self.window, cursor);
                if self.cursor != 0 {
                    XFreeCursor(self.display, self.cursor);
                }
                self.cursor = cursor;
                XFlush(self.display);
            }
        }
    }

    fn set_clipboard_text(&mut self, text: String) {
        self.clipboard.set(text);
        unsafe {
            XSetSelectionOwner(
                self.display,
                self.atoms.clipboard,
                self.window,
                CURRENT_TIME,
            );
            XFlush(self.display);
            if XGetSelectionOwner(self.display, self.atoms.clipboard) != self.window {
                self.clipboard.clear();
            }
        }
    }

    fn set_clipboard_files(&mut self, paths: &[PathBuf], cut: bool) {
        if !self.clipboard.set_files(paths, cut) {
            return;
        }
        unsafe {
            XSetSelectionOwner(
                self.display,
                self.atoms.clipboard,
                self.window,
                CURRENT_TIME,
            );
            XFlush(self.display);
            if XGetSelectionOwner(self.display, self.atoms.clipboard) != self.window {
                self.clipboard.clear();
            }
        }
    }

    fn request_clipboard_text(&mut self) {
        self.convert_selection_with_fallbacks(
            self.atoms.clipboard,
            self.atoms.utf8_string,
            PendingKind::Text,
            CURRENT_TIME,
            vec![XA_STRING],
        );
    }

    fn request_clipboard_files(&mut self) {
        // Best file payload first: GNOME carries cut, uri-list
        // is copy, plain text is the last resort. Each refusal
        // walks to the next target (see on_selection_notify).
        self.convert_selection_with_fallbacks(
            self.atoms.clipboard,
            self.atoms.gnome_copied_files,
            PendingKind::Text,
            CURRENT_TIME,
            vec![
                self.atoms.crabby_clip_target,
                self.atoms.uri_list,
                self.atoms.utf8_string,
                XA_STRING,
            ],
        );
    }

    fn request_clipboard_image(&mut self) {
        self.convert_selection(
            self.atoms.clipboard,
            self.atoms.image_png,
            PendingKind::Image,
            CURRENT_TIME,
        );
    }

    fn set_primary_text(&mut self, text: String) {
        self.primary.set(text);
        unsafe {
            XSetSelectionOwner(self.display, XA_PRIMARY, self.window, CURRENT_TIME);
            XFlush(self.display);
            if XGetSelectionOwner(self.display, XA_PRIMARY) != self.window {
                self.primary.clear();
            }
        }
    }

    fn request_primary_text(&mut self) {
        self.convert_selection_with_fallbacks(
            XA_PRIMARY,
            self.atoms.utf8_string,
            PendingKind::Text,
            CURRENT_TIME,
            vec![XA_STRING],
        );
    }

    fn confirm_external_drop(&mut self, accepted: bool) {
        if let Some((source, action, had_paths, _at)) = self.pending_xdnd_finish.take() {
            let success = accepted && had_paths;
            let performed = if success {
                action.map(|a| self.action_atom(a)).unwrap_or(0)
            } else {
                0
            };
            self.send_client(
                source,
                self.atoms.xdnd_finished,
                dnd::xdnd_finished_data(self.window, success, performed).map(|v| v as c_long),
            );
        }
    }

    fn file_drag_support(&self) -> dnd::DragOutSupport {
        dnd::DragOutSupport::Supported {
            protocol: dnd::DragProtocol::Xdnd,
            actions: &dnd::OFFERED_ACTIONS,
        }
    }

    fn start_file_drag(&mut self, paths: &[PathBuf]) -> dnd::DragStartOutcome {
        self.run_file_drag(paths)
    }
}

impl Drop for X11Window {
    fn drop(&mut self) {
        unsafe {
            if !self.xic.is_null() {
                XDestroyIC(self.xic);
            }
            if !self.xim.is_null() {
                XCloseIM(self.xim);
            }
            if !self.image.is_null() {
                (*self.image).data = ptr::null_mut();
                XDestroyImage(self.image);
            }
            if self.cursor != 0 {
                XFreeCursor(self.display, self.cursor);
            }
            XFreeGC(self.display, self.gc);
            XDestroyWindow(self.display, self.window);
            XCloseDisplay(self.display);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keysym_mapping() {
        assert_eq!(key_from_keysym(0xff0d), Key::Enter);
        assert_eq!(key_from_keysym(0xff1b), Key::Escape);
        assert_eq!(key_from_keysym(b'a' as c_ulong), Key::Char('a'));
        assert_eq!(key_from_keysym(0xffbe), Key::F(1));
        assert_eq!(key_from_keysym(0xff51), Key::Left);
    }

    #[test]
    fn latin1_title_transliterates_dashes() {
        assert_eq!(
            latin1_title("zelenin \u{2014} CrabbyFiles"),
            b"zelenin - CrabbyFiles".to_vec()
        );
        assert_eq!(
            latin1_title("caf\u{e9} \u{65e5}"),
            vec![b'c', b'a', b'f', 0xe9, b' ', b'?']
        );
    }

    #[test]
    fn wm_normal_hints_encode_min_size_only() {
        let hints = wm_normal_hints_min_size(600, 400);
        assert_eq!(hints.len(), 18);
        assert_eq!(hints[0], 1 << 4, "PMinSize only");
        assert_eq!(hints[5], 600);
        assert_eq!(hints[6], 400);
        assert!(
            hints
                .iter()
                .enumerate()
                .all(|(i, v)| matches!(i, 0 | 5 | 6) || *v == 0),
            "no other hint claimed: {hints:?}"
        );
    }

    #[test]
    fn xvfb_min_size_publishes_wm_normal_hints() {
        let Some(_xvfb) = start_xvfb(192) else { return };
        let mut win = small_window("min size");
        win.set_min_size(600, 400);
        unsafe {
            let (mut ty, mut format, mut nitems, mut after) =
                (0 as Atom, 0 as c_int, 0 as c_ulong, 0 as c_ulong);
            let mut data: *mut u8 = ptr::null_mut();
            let status = XGetWindowProperty(
                win.display,
                win.window,
                XA_WM_NORMAL_HINTS,
                0,
                64,
                0,
                XA_WM_SIZE_HINTS,
                &mut ty,
                &mut format,
                &mut nitems,
                &mut after,
                &mut data,
            );
            assert_eq!(status, 0);
            assert_eq!(ty, XA_WM_SIZE_HINTS);
            assert_eq!(format, 32);
            assert_eq!(nitems, 18);
            let hints = std::slice::from_raw_parts(data as *const c_long, 18).to_vec();
            XFree(data as *mut c_void);
            // Device pixels at the window's scale.
            let (pw, ph) = win.scale.physical_size(600, 400);
            assert_eq!(hints, wm_normal_hints_min_size(pw, ph).to_vec());
        }
    }

    #[test]
    fn xvfb_title_is_utf8_net_wm_name() {
        let Some(_xvfb) = start_xvfb(191) else { return };
        let mut win = small_window("zelenin \u{2014} CrabbyFiles");
        win.set_title("zelenin \u{2014} CrabbyFiles");
        let read_prop = |property: Atom| -> (Atom, Vec<u8>) {
            unsafe {
                let (mut ty, mut format, mut nitems, mut after) =
                    (0 as Atom, 0 as c_int, 0 as c_ulong, 0 as c_ulong);
                let mut data: *mut u8 = ptr::null_mut();
                let status = XGetWindowProperty(
                    win.display,
                    win.window,
                    property,
                    0,
                    1024,
                    0,
                    0, // AnyPropertyType
                    &mut ty,
                    &mut format,
                    &mut nitems,
                    &mut after,
                    &mut data,
                );
                assert_eq!(status, 0);
                let bytes = std::slice::from_raw_parts(data, nitems as usize).to_vec();
                XFree(data as *mut c_void);
                (ty, bytes)
            }
        };
        let (ty, bytes) = read_prop(win.atom("_NET_WM_NAME"));
        assert_eq!(ty, win.atoms.utf8_string);
        assert_eq!(bytes, "zelenin \u{2014} CrabbyFiles".as_bytes());
        let (ty, bytes) = read_prop(XA_WM_NAME);
        assert_eq!(ty, XA_STRING);
        assert_eq!(bytes, b"zelenin - CrabbyFiles".to_vec());
    }

    #[test]
    fn state_modifiers() {
        let m = modifiers_from_state(1 | 4 | 64);
        assert!(m.shift && m.ctrl && m.meta && !m.alt);
    }

    // ---- Xvfb integration tests (skipped without Xvfb/xdotool) ----------

    static XVFB_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct XvfbGuard {
        child: std::process::Child,
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    impl Drop for XvfbGuard {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
            std::env::remove_var("DISPLAY");
        }
    }

    fn start_xvfb(display: u32) -> Option<XvfbGuard> {
        let lock = XVFB_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // Clear stale socket/lock from a previously killed server.
        let _ = std::fs::remove_file(format!("/tmp/.X11-unix/X{display}"));
        let _ = std::fs::remove_file(format!("/tmp/.X{display}-lock"));
        let child = std::process::Command::new("Xvfb")
            .args([
                format!(":{display}"),
                "-screen".into(),
                "0".into(),
                "1024x768x24".into(),
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .ok()?;
        let socket = format!("/tmp/.X11-unix/X{display}");
        for _ in 0..100 {
            if std::path::Path::new(&socket).exists() {
                std::env::set_var("DISPLAY", format!(":{display}"));
                return Some(XvfbGuard { child, _lock: lock });
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        None
    }

    fn small_window(title: &str) -> X11Window {
        X11Window::new(&WindowConfig {
            title: title.into(),
            width: 200,
            height: 200,
        })
        .expect("window on Xvfb")
    }

    #[test]
    fn xvfb_incr_clipboard_and_primary() {
        let Some(_xvfb) = start_xvfb(187) else { return };
        let mut owner = small_window("owner");
        let mut requester = small_window("requester");
        // 1 MiB > INCR_THRESHOLD: forces INCR in both directions.
        let big: String = (0..1_000_000)
            .map(|i| (b'a' + (i % 26) as u8) as char)
            .collect();
        owner.set_clipboard_text(big.clone());
        owner.set_primary_text("primary-hello".into());

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop2 = stop.clone();
        let owner_thread = std::thread::spawn(move || {
            while !stop2.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = owner.next_event(Duration::from_millis(50));
            }
        });

        requester.request_clipboard_text();
        let mut got = None;
        for _ in 0..40 {
            if let Some(Event::PasteText(text)) = requester.next_event(Duration::from_millis(250)) {
                got = Some(text);
                break;
            }
        }
        assert_eq!(got.as_deref(), Some(big.as_str()));

        requester.request_primary_text();
        let mut got = None;
        for _ in 0..40 {
            if let Some(Event::PasteText(text)) = requester.next_event(Duration::from_millis(250)) {
                got = Some(text);
                break;
            }
        }
        assert_eq!(got.as_deref(), Some("primary-hello"));

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        owner_thread.join().unwrap();
    }

    #[test]
    fn xvfb_xdnd_drag_out_two_windows() {
        if std::process::Command::new("xdotool")
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_err()
        {
            return;
        }
        let Some(_xvfb) = start_xvfb(188) else { return };
        let display = std::env::var("DISPLAY").unwrap();
        let mut source = small_window("source");
        let mut target = small_window("target");
        unsafe {
            XMoveWindow(target.display, target.window, 400, 0);
            XFlush(target.display);
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let target_thread = std::thread::spawn(move || {
            for _ in 0..200 {
                match target.next_event(Duration::from_millis(100)) {
                    Some(Event::DropFiles {
                        paths,
                        x,
                        y,
                        action,
                        source_deletes,
                    }) => {
                        // The finish is held until confirmed; a
                        // performed Move would delete at the source.
                        assert_eq!(action, Some(crate::dnd::DropAction::Copy));
                        assert!(!source_deletes);
                        target.confirm_external_drop(true);
                        let _ = tx.send((paths, x, y));
                        return;
                    }
                    _ => {}
                }
            }
        });
        std::thread::sleep(Duration::from_millis(300));

        let xdotool = |args: &[&str]| {
            std::process::Command::new("xdotool")
                .args(args)
                .env("DISPLAY", &display)
                .status()
                .expect("xdotool runs");
        };
        xdotool(&["mousemove", "100", "100", "mousedown", "1"]);
        std::thread::sleep(Duration::from_millis(200));
        let mover = {
            let display = display.clone();
            std::thread::spawn(move || {
                let run = |args: &[&str]| {
                    std::process::Command::new("xdotool")
                        .args(args)
                        .env("DISPLAY", &display)
                        .status()
                        .expect("xdotool runs");
                };
                std::thread::sleep(Duration::from_millis(400));
                run(&["mousemove", "500", "100"]);
                std::thread::sleep(Duration::from_millis(800));
                run(&["mouseup", "1"]);
            })
        };

        let started = source.start_file_drag(&[PathBuf::from("/tmp/dragged file.txt")]);
        assert!(
            started.started(),
            "drag source should take over: {started:?}"
        );
        let mut finished = None;
        for _ in 0..20 {
            if let Some(Event::DragFinished { accepted }) =
                source.next_event(Duration::from_millis(250))
            {
                finished = Some(accepted);
                break;
            }
        }
        assert_eq!(finished, Some(true));
        let (paths, x, y) = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("target receives drop");
        assert_eq!(paths, vec![PathBuf::from("/tmp/dragged file.txt")]);
        assert!(
            (0..200).contains(&x) && (0..200).contains(&y),
            "drop at {x},{y}"
        );
        mover.join().unwrap();
        target_thread.join().unwrap();
    }
    #[test]
    fn xvfb_scale_xft_dpi_and_dead_key_compose() {
        if std::process::Command::new("xdotool")
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_err()
        {
            return;
        }
        let Some(_xvfb) = start_xvfb(189) else { return };
        let display = std::env::var("DISPLAY").unwrap();
        std::env::remove_var("CRABBY_SCALE");
        // Publish Xft.dpi=144 (150%) on the root window, like GNOME.
        let probe = small_window("probe");
        let set_dpi = |win: &X11Window, dpi: u32| unsafe {
            let atom = win.atom("RESOURCE_MANAGER");
            let value = format!("Xft.dpi:\t{dpi}\n");
            XChangeProperty(
                win.display,
                win.root,
                atom,
                XA_STRING,
                8,
                PROP_MODE_REPLACE,
                value.as_ptr(),
                value.len() as c_int,
            );
            XFlush(win.display);
        };
        set_dpi(&probe, 144);
        let mut win = small_window("scaled");
        assert_eq!(win.scale_factor(), 1.5);
        assert_eq!(win.size(), (200, 200)); // logical
        assert_eq!((win.phys_width, win.phys_height), (300, 300));
        // Presenting a device-pixel frame works.
        win.present(&vec![0xff112233; 300 * 300], 300, 300);

        let xdotool = |args: &[&str]| {
            std::process::Command::new("xdotool")
                .args(args)
                .env("DISPLAY", &display)
                .status()
                .expect("xdotool runs");
        };
        // Pointer at device (150, 75) reports logical (100, 50).
        xdotool(&["mousemove", "150", "75"]);
        let mut motion = None;
        for _ in 0..20 {
            if let Some(Event::MouseMove { x, y, .. }) = win.next_event(Duration::from_millis(250))
            {
                motion = Some((x, y));
            }
            if motion == Some((100, 50)) {
                break;
            }
        }
        assert_eq!(motion, Some((100, 50)));

        // Dead-key compose: ´ then e -> preedit ´, commit é.
        win.set_text_input_rect(Some((10.0, 10.0, 180.0, 30.0)));
        xdotool(&["mousemove", "50", "50", "click", "1"]);
        std::thread::sleep(Duration::from_millis(200));
        while win.next_event(Duration::from_millis(50)).is_some() {}
        // Map an unused keycode to dead_acute permanently, like an
        // international layout does. (xdotool's synthetic
        // dead_acute uses a temporary keymap that is gone before
        // delivery, and setxkbmap does not take effect on Xvfb.)
        unsafe {
            let mut keysym: c_ulong = 0xfe51; // dead_acute
            XChangeKeyboardMapping(win.display, 200, 1, &mut keysym, 1);
            XFlush(win.display);
        }
        std::thread::sleep(Duration::from_millis(200));
        xdotool(&["key", "200"]);
        std::thread::sleep(Duration::from_millis(200));
        xdotool(&["key", "e"]);
        let mut saw_preedit = false;
        let mut committed = String::new();
        let mut seen: Vec<String> = Vec::new();
        for _ in 0..30 {
            let ev = win.next_event(Duration::from_millis(250));
            seen.push(format!("{ev:?}"));
            match ev {
                Some(Event::Preedit(Some(comp))) if comp.text == "´" => saw_preedit = true,
                Some(Event::Text(t)) => {
                    committed.push_str(&t);
                    if committed.contains('é') {
                        break;
                    }
                }
                _ => {}
            }
        }
        // With an IM running, composition may happen inside it
        // (preedit callbacks) or via our dead-key fallback (accent
        // preedit); either way the commit must be é, never plain e.
        assert_eq!(committed, "é", "saw_preedit={saw_preedit} seen={seen:?}");

        // Live scale change: Xft.dpi 144 -> 96.
        set_dpi(&probe, 96);
        let mut scale_event = None;
        for _ in 0..20 {
            if let Some(Event::ScaleChanged { scale }) = win.next_event(Duration::from_millis(250))
            {
                scale_event = Some(scale);
                break;
            }
        }
        assert_eq!(scale_event, Some(1.0));
        assert_eq!(win.scale_factor(), 1.0);
        assert_eq!(win.size(), (200, 200)); // logical size preserved
        drop(probe);
    }
}
