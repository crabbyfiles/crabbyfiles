//! macOS Cocoa backend via direct Objective-C runtime FFI.
//!
//! No external crates and no Objective-C source: classes are looked
//! up with `objc_getClass`, messages are sent through typed
//! `objc_msgSend` function pointers, and our `NSView` subclass is
//! created at runtime with `objc_allocateClassPair` +
//! `class_addMethod`. Only AppKit/Foundation/objc system frameworks
//! are linked, which is platform, not a dependency (same policy as
//! Win32 FFI on Windows and libX11 FFI on Linux).
//!
//! Design notes / honest limits (this backend is type-checked for
//! `aarch64-apple-darwin` and `x86_64-apple-darwin` in the Linux dev
//! VM but has **never run on a Mac**):
//! - Single window. State lives in one global; a second
//!   `MacWindow` would share it.
//! - The CPU framebuffer is presented through `NSBitmapImageRep`
//!   in `drawRect:`. Coordinates are logical points with a flipped
//!   view (origin top-left, matching the other backends). HiDPI:
//!   the app renders at `backingScaleFactor` device pixels and the
//!   rep's point size is set to the logical size, so Retina output
//!   is 1:1 instead of upscaled; backing changes (moving between
//!   displays) arrive via `viewDidChangeBackingProperties`.
//! - `NSRect` returns by value go through a helper that uses
//!   `objc_msgSend_stret` on x86_64 (needed for
//!   `firstRectForCharacterRange:` coordinate conversion).
//! - IME: the view conforms to `NSTextInputClient` at runtime and
//!   `keyDown:` routes through the `NSTextInputContext`, so marked
//!   text (Japanese/Chinese/Korean composition, dead keys) shows
//!   underlined in the focused field, commits arrive as text, and
//!   the candidate window anchors at the field rect we report from
//!   `firstRectForCharacterRange:`.
//! - Drag-out uses `NSDraggingSession` with no drag image; it must
//!   be started while a mouse event is current, so we replay the
//!   last stored mouse event. Finder copy/paste of files works via
//!   file URLs on the pasteboard; our own copy marker stays text.

use std::collections::VecDeque;
use std::ffi::{c_char, c_void, CString};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use super::ime::{byte_to_utf16, utf16_to_byte};
use super::{
    Composition, CursorShape, Event, Key, Modifiers, MouseButton, PlatformError, Window,
    WindowConfig,
};
use foundation::ScaleFactor;

type Id = *mut c_void;
type Sel = *mut c_void;
type Class = *mut c_void;
type Bool = i8;
const YES: Bool = 1;
const NO: Bool = 0;
const NIL: Id = std::ptr::null_mut();

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NSPoint {
    x: f64,
    y: f64,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NSSize {
    width: f64,
    height: f64,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NSRect {
    origin: NSPoint,
    size: NSSize,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NSRange {
    location: u64,
    length: u64,
}

const NS_NOT_FOUND: u64 = u64::MAX;

#[repr(C)]
struct ObjcSuper {
    receiver: Id,
    super_class: Class,
}

#[link(name = "objc")]
extern "C" {
    fn objc_getClass(name: *const c_char) -> Class;
    fn sel_registerName(name: *const c_char) -> Sel;
    fn objc_allocateClassPair(superclass: Class, name: *const c_char, extra: usize) -> Class;
    fn objc_registerClassPair(cls: Class);
    fn class_addMethod(cls: Class, name: Sel, imp: *mut c_void, types: *const c_char) -> Bool;
    fn objc_getProtocol(name: *const c_char) -> *mut c_void;
    fn class_addProtocol(cls: Class, protocol: *mut c_void) -> Bool;
    fn sel_getName(sel: Sel) -> *const c_char;
    fn objc_msgSend(receiver: Id, op: Sel, ...) -> Id;
    fn objc_msgSendSuper(super_: *const ObjcSuper, op: Sel, ...) -> Id;
    #[cfg(target_arch = "x86_64")]
    fn objc_msgSend_stret(out: *mut NSRect, receiver: Id, op: Sel, ...);
}

#[link(name = "AppKit", kind = "framework")]
extern "C" {
    static NSPasteboardTypeString: Id;
    static NSPasteboardTypeFileURL: Id;
    static NSPasteboardTypePNG: Id;
    static NSPasteboardTypeTIFF: Id;
    static NSDeviceRGBColorSpace: Id;
}

#[link(name = "Foundation", kind = "framework")]
extern "C" {
    static NSDefaultRunLoopMode: Id;
    fn NSHomeDirectory() -> Id;
}

/// Send a message with a typed signature. `objc_msgSend` is
/// variadic in C; transmuting it to the exact function-pointer type
/// is the standard Rust FFI pattern for it.
macro_rules! msg {
    ($recv:expr, $sel:expr, $sig:ty $(, $arg:expr)* $(,)?) => {{
        let f: $sig = std::mem::transmute(objc_msgSend as *const c_void);
        f($recv, $sel $(, $arg)*)
    }};
}

/// Send a message returning `NSRect` by value (stret on x86_64,
/// register return on arm64).
unsafe fn msg_rect(recv: Id, selector: Sel, rect: NSRect, arg: Id) -> NSRect {
    #[cfg(target_arch = "x86_64")]
    {
        let mut out = NSRect::default();
        let f: unsafe extern "C" fn(*mut NSRect, Id, Sel, NSRect, Id) =
            std::mem::transmute(objc_msgSend_stret as *const c_void);
        f(&mut out, recv, selector, rect, arg);
        out
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        msg!(
            recv,
            selector,
            unsafe extern "C" fn(Id, Sel, NSRect, Id) -> NSRect,
            rect,
            arg
        )
    }
}

fn cls(name: &str) -> Class {
    let c = CString::new(name).unwrap();
    unsafe { objc_getClass(c.as_ptr()) }
}
fn sel(name: &str) -> Sel {
    let c = CString::new(name).unwrap();
    unsafe { sel_registerName(c.as_ptr()) }
}
fn nsstring(s: &str) -> Id {
    let c = CString::new(s).unwrap_or_else(|_| CString::new("").unwrap());
    unsafe {
        msg!(
            cls("NSString"),
            sel("stringWithUTF8String:"),
            unsafe extern "C" fn(Id, Sel, *const c_char) -> Id,
            c.as_ptr()
        )
    }
}
fn rust_string(ns: Id) -> Option<String> {
    if ns.is_null() {
        return None;
    }
    unsafe {
        let p: *const c_char = msg!(
            ns,
            sel("UTF8String"),
            unsafe extern "C" fn(Id, Sel) -> *const c_char
        );
        if p.is_null() {
            None
        } else {
            // Bounded scan: peer/AppKit strings must not be copied
            // without limit. Over-cap strings are refused whole.
            let mut len = 0usize;
            while len <= crate::clipboard::MAX_CLIPBOARD_BYTES && *p.add(len) != 0 {
                len += 1;
            }
            if len > crate::clipboard::MAX_CLIPBOARD_BYTES {
                return None;
            }
            Some(
                String::from_utf8_lossy(std::slice::from_raw_parts(p as *const u8, len))
                    .into_owned(),
            )
        }
    }
}
fn retain(obj: Id) -> Id {
    if obj.is_null() {
        return obj;
    }
    unsafe { msg!(obj, sel("retain"), unsafe extern "C" fn(Id, Sel) -> Id) }
}
fn release(obj: Id) {
    if !obj.is_null() {
        unsafe {
            msg!(obj, sel("release"), unsafe extern "C" fn(Id, Sel));
        }
    }
}

// ---------------------------------------------------------------------------
// Global single-window state (callbacks have no user-data pointer)
// ---------------------------------------------------------------------------

struct State {
    queue: VecDeque<Event>,
    frame: Option<(Arc<Vec<u8>>, u32, u32)>, // RGBA bytes, device pixels
    size: (u32, u32),                        // logical points
    scale: ScaleFactor,
    modifiers: Modifiers,
    view: usize,
    window: usize,
    last_mouse_event: usize, // retained NSEvent*
    last_mouse_pos: (i32, i32),
    /// NSTextInputClient marked text + its selected range (UTF-16).
    marked: String,
    marked_selected: (u64, u64),
    text_input_rect: Option<(f32, f32, f32, f32)>,
}

fn state() -> &'static Mutex<State> {
    static STATE: OnceLock<Mutex<State>> = OnceLock::new();
    STATE.get_or_init(|| {
        Mutex::new(State {
            queue: VecDeque::new(),
            frame: None,
            size: (1180, 760),
            scale: foundation::env_scale_override().unwrap_or(ScaleFactor::ONE),
            modifiers: Modifiers::NONE,
            view: 0,
            window: 0,
            last_mouse_event: 0,
            last_mouse_pos: (0, 0),
            marked: String::new(),
            marked_selected: (0, 0),
            text_input_rect: None,
        })
    })
}

fn push(event: Event) {
    crate::push_bounded(&mut state().lock().unwrap().queue, event);
}

fn modifiers_from_flags(flags: u64) -> Modifiers {
    Modifiers {
        shift: flags & (1 << 17) != 0,
        ctrl: flags & (1 << 18) != 0,
        alt: flags & (1 << 19) != 0,  // Option
        meta: flags & (1 << 20) != 0, // Command
    }
}

unsafe fn event_pos(view: Id, event: Id) -> (i32, i32) {
    let loc: NSPoint = msg!(
        event,
        sel("locationInWindow"),
        unsafe extern "C" fn(Id, Sel) -> NSPoint
    );
    // convertPoint:fromView: with nil = window coordinates; the
    // flipped view makes the result top-left origin.
    let p: NSPoint = msg!(
        view,
        sel("convertPoint:fromView:"),
        unsafe extern "C" fn(Id, Sel, NSPoint, Id) -> NSPoint,
        loc,
        NIL
    );
    (p.x as i32, p.y as i32)
}

unsafe fn event_modifiers(event: Id) -> Modifiers {
    let flags: u64 = msg!(
        event,
        sel("modifierFlags"),
        unsafe extern "C" fn(Id, Sel) -> u64
    );
    let mods = modifiers_from_flags(flags);
    state().lock().unwrap().modifiers = mods;
    mods
}

unsafe fn remember_mouse_event(event: Id, pos: (i32, i32)) {
    let mut st = state().lock().unwrap();
    if st.last_mouse_event != 0 {
        release(st.last_mouse_event as Id);
    }
    st.last_mouse_event = retain(event) as usize;
    st.last_mouse_pos = pos;
}

// ---------------------------------------------------------------------------
// NSView subclass method implementations
// ---------------------------------------------------------------------------

extern "C" fn imp_is_flipped(_this: Id, _cmd: Sel) -> Bool {
    YES
}
extern "C" fn imp_accepts_first_responder(_this: Id, _cmd: Sel) -> Bool {
    YES
}

extern "C" fn imp_draw_rect(this: Id, _cmd: Sel, rect: NSRect) {
    let frame = state().lock().unwrap().frame.clone();
    let Some((rgba, w, h)) = frame else {
        return;
    };
    if w == 0 || h == 0 {
        return;
    }
    unsafe {
        let mut planes: [*mut u8; 5] = [
            rgba.as_ptr() as *mut u8,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        ];
        let rep: Id = msg!(
            cls("NSBitmapImageRep"),
            sel("alloc"),
            unsafe extern "C" fn(Id, Sel) -> Id
        );
        let rep: Id = msg!(
            rep,
            sel("initWithBitmapDataPlanes:pixelsWide:pixelsHigh:bitsPerSample:samplesPerPixel:hasAlpha:isPlanar:colorSpaceName:bytesPerRow:bitsPerPixel:"),
            unsafe extern "C" fn(Id, Sel, *mut *mut u8, i64, i64, i64, i64, Bool, Bool, Id, i64, i64) -> Id,
            planes.as_mut_ptr(),
            w as i64,
            h as i64,
            8,
            4,
            YES,
            NO,
            NSDeviceRGBColorSpace,
            (w * 4) as i64,
            32
        );
        if rep.is_null() {
            return;
        }
        // Full bounds, not just the dirty rect: the rep is the
        // whole framebuffer. Its point size is the logical size,
        // so device pixels map 1:1 on Retina instead of upscaling.
        let size = state().lock().unwrap().size;
        msg!(
            rep,
            sel("setSize:"),
            unsafe extern "C" fn(Id, Sel, NSSize),
            NSSize {
                width: size.0 as f64,
                height: size.1 as f64,
            }
        );
        let dest = NSRect {
            origin: NSPoint { x: 0.0, y: 0.0 },
            size: NSSize {
                width: size.0 as f64,
                height: size.1 as f64,
            },
        };
        let _ = (this, rect);
        // NSImageRep (not NSImage) selector: the 4-arg
        // drawInRect:fromRect:operation:fraction: is NSImage-only
        // and throws NSInvalidArgumentException on a rep - caught
        // by macOS CI smoke on first real run.
        msg!(
            rep,
            sel("drawInRect:fromRect:operation:fraction:respectFlipped:hints:"),
            unsafe extern "C" fn(Id, Sel, NSRect, NSRect, u64, f64, Bool, Id),
            dest,
            NSRect::default(), // zero rect = whole image
            1,                 // NSCompositingOperationCopy
            1.0,
            YES, // respectFlipped: our view is flipped (top-left origin)
            NIL
        );
        release(rep);
    }
}

extern "C" fn imp_set_frame_size(this: Id, cmd: Sel, size: NSSize) {
    unsafe {
        let super_ = ObjcSuper {
            receiver: this,
            super_class: cls("NSView"),
        };
        let f: unsafe extern "C" fn(*const ObjcSuper, Sel, NSSize) =
            std::mem::transmute(objc_msgSendSuper as *const c_void);
        f(&super_, cmd, size);
    }
    let (w, h) = (size.width.max(1.0) as u32, size.height.max(1.0) as u32);
    let mut st = state().lock().unwrap();
    if st.size != (w, h) {
        st.size = (w, h);
        crate::push_bounded(
            &mut st.queue,
            Event::Resize {
                width: w,
                height: h,
            },
        );
    }
}

macro_rules! mouse_imp {
    ($name:ident, $button:expr, $down:expr) => {
        extern "C" fn $name(this: Id, _cmd: Sel, event: Id) {
            unsafe {
                let pos = event_pos(this, event);
                let modifiers = event_modifiers(event);
                remember_mouse_event(event, pos);
                let button: MouseButton = $button;
                if $down {
                    push(Event::MouseDown {
                        x: pos.0,
                        y: pos.1,
                        button,
                        modifiers,
                    });
                } else {
                    push(Event::MouseUp {
                        x: pos.0,
                        y: pos.1,
                        button,
                        modifiers,
                    });
                }
            }
        }
    };
}
mouse_imp!(imp_mouse_down, MouseButton::Left, true);
mouse_imp!(imp_mouse_up, MouseButton::Left, false);
mouse_imp!(imp_right_mouse_down, MouseButton::Right, true);
mouse_imp!(imp_right_mouse_up, MouseButton::Right, false);
mouse_imp!(imp_other_mouse_down, MouseButton::Middle, true);
mouse_imp!(imp_other_mouse_up, MouseButton::Middle, false);

extern "C" fn imp_mouse_moved(this: Id, _cmd: Sel, event: Id) {
    unsafe {
        let pos = event_pos(this, event);
        let modifiers = event_modifiers(event);
        remember_mouse_event(event, pos);
        push(Event::MouseMove {
            x: pos.0,
            y: pos.1,
            modifiers,
        });
    }
}
// Dragging with a button held reports as mouseDragged: etc.; the
// app tracks buttons itself, so these are moves.
extern "C" fn imp_mouse_dragged(this: Id, cmd: Sel, event: Id) {
    imp_mouse_moved(this, cmd, event)
}
extern "C" fn imp_mouse_exited(_this: Id, _cmd: Sel, _event: Id) {
    push(Event::PointerLeave);
}

extern "C" fn imp_scroll_wheel(this: Id, _cmd: Sel, event: Id) {
    unsafe {
        let pos = event_pos(this, event);
        let modifiers = event_modifiers(event);
        let dx: f64 = msg!(
            event,
            sel("scrollingDeltaX"),
            unsafe extern "C" fn(Id, Sel) -> f64
        );
        let dy: f64 = msg!(
            event,
            sel("scrollingDeltaY"),
            unsafe extern "C" fn(Id, Sel) -> f64
        );
        let precise: Bool = msg!(
            event,
            sel("hasPreciseScrollingDeltas"),
            unsafe extern "C" fn(Id, Sel) -> Bool
        );
        // Trackpad deltas are in points; convert to lines.
        let scale = if precise != NO { 1.0 / 12.0 } else { 1.0 };
        // macOS: positive deltaY = scroll up. Ours: positive = down.
        push(Event::Wheel {
            x: pos.0,
            y: pos.1,
            delta_x: (-dx * scale) as f32,
            delta_y: (-dy * scale) as f32,
            modifiers,
        });
    }
}

fn key_from_code(code: u16) -> Option<Key> {
    Some(match code {
        36 | 76 => Key::Enter, // Return / keypad Enter
        53 => Key::Escape,
        51 => Key::Backspace,
        117 => Key::Delete,
        48 => Key::Tab,
        49 => Key::Space,
        123 => Key::Left,
        124 => Key::Right,
        125 => Key::Down,
        126 => Key::Up,
        115 => Key::Home,
        119 => Key::End,
        116 => Key::PageUp,
        121 => Key::PageDown,
        122 => Key::F(1),
        120 => Key::F(2),
        99 => Key::F(3),
        118 => Key::F(4),
        96 => Key::F(5),
        97 => Key::F(6),
        98 => Key::F(7),
        100 => Key::F(8),
        101 => Key::F(9),
        109 => Key::F(10),
        103 => Key::F(11),
        111 => Key::F(12),
        _ => return None,
    })
}

unsafe fn key_event(event: Id, pressed: bool) {
    let modifiers = event_modifiers(event);
    let code: u16 = msg!(event, sel("keyCode"), unsafe extern "C" fn(Id, Sel) -> u16);
    let ignoring: Id = msg!(
        event,
        sel("charactersIgnoringModifiers"),
        unsafe extern "C" fn(Id, Sel) -> Id
    );
    let chars: Id = msg!(
        event,
        sel("characters"),
        unsafe extern "C" fn(Id, Sel) -> Id
    );
    let key = key_from_code(code).or_else(|| {
        rust_string(ignoring)
            .and_then(|s| s.chars().next())
            .filter(|c| !c.is_control())
            .map(Key::Char)
    });
    if let Some(key) = key {
        push(Event::Key {
            key,
            pressed,
            modifiers,
        });
    }
    if pressed && !modifiers.meta && !modifiers.ctrl {
        if let Some(text) = rust_string(chars) {
            let text: String = text.chars().filter(|c| !c.is_control()).collect();
            if !text.is_empty() {
                push(Event::Text(text));
            }
        }
    }
}
extern "C" fn imp_key_down(this: Id, _cmd: Sel, event: Id) {
    unsafe {
        let modifiers = event_modifiers(event);
        if modifiers.meta || modifiers.ctrl {
            // Shortcuts bypass the IME.
            key_event(event, true);
            return;
        }
        // Route through the text input context: composition keys
        // produce marked text / commits / doCommandBySelector:,
        // everything else returns NO and falls back to raw keys.
        let context: Id = msg!(
            this,
            sel("inputContext"),
            unsafe extern "C" fn(Id, Sel) -> Id
        );
        let handled: Bool = if context.is_null() {
            NO
        } else {
            msg!(
                context,
                sel("handleEvent:"),
                unsafe extern "C" fn(Id, Sel, Id) -> Bool,
                event
            )
        };
        if handled == NO {
            key_event(event, true);
        }
    }
}
extern "C" fn imp_key_up(_this: Id, _cmd: Sel, event: Id) {
    unsafe { key_event(event, false) }
}
extern "C" fn imp_flags_changed(_this: Id, _cmd: Sel, event: Id) {
    unsafe {
        event_modifiers(event);
    }
}

// Window delegate (the view doubles as delegate).
extern "C" fn imp_window_should_close(_this: Id, _cmd: Sel, _sender: Id) -> Bool {
    push(Event::Close);
    NO // the app decides; it exits the process on Close
}
extern "C" fn imp_window_did_become_key(_this: Id, _cmd: Sel, _note: Id) {
    push(Event::Focus(true));
}
extern "C" fn imp_window_did_resign_key(_this: Id, _cmd: Sel, _note: Id) {
    push(Event::Focus(false));
}

// Drag destination.
unsafe fn pasteboard_file_paths(pasteboard: Id) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let items: Id = msg!(
        pasteboard,
        sel("pasteboardItems"),
        unsafe extern "C" fn(Id, Sel) -> Id
    );
    if items.is_null() {
        return out;
    }
    let count: u64 = msg!(items, sel("count"), unsafe extern "C" fn(Id, Sel) -> u64);
    for i in 0..count.min(crate::dnd::MAX_DROP_PATHS as u64) {
        let item: Id = msg!(
            items,
            sel("objectAtIndex:"),
            unsafe extern "C" fn(Id, Sel, u64) -> Id,
            i
        );
        let url_str: Id = msg!(
            item,
            sel("stringForType:"),
            unsafe extern "C" fn(Id, Sel, Id) -> Id,
            NSPasteboardTypeFileURL
        );
        if let Some(s) = rust_string(url_str) {
            let url: Id = msg!(
                cls("NSURL"),
                sel("URLWithString:"),
                unsafe extern "C" fn(Id, Sel, Id) -> Id,
                nsstring(&s)
            );
            if !url.is_null() {
                let path: Id = msg!(url, sel("path"), unsafe extern "C" fn(Id, Sel) -> Id);
                if let Some(p) = rust_string(path) {
                    out.push(PathBuf::from(p));
                }
            }
        }
    }
    out
}

/// Negotiate the NSDragOperation we will perform: intersect the
/// source's operation mask with copy/move/link, modifiers win
/// (Option copy, Command move, Command+Option link/alias), copy
/// is the safe default. Returns (mask, action).
unsafe fn negotiated_drag_operation(sender: Id) -> (u64, Option<crate::dnd::DropAction>) {
    let source_mask: u64 = msg!(
        sender,
        sel("draggingSourceOperationMask"),
        unsafe extern "C" fn(Id, Sel) -> u64
    );
    // NSDragOperationCopy=1, Link=2, Generic=4, Move=16.
    let offered_copy = source_mask & (1 | 4) != 0;
    let offered_link = source_mask & 2 != 0;
    let offered_move = source_mask & 16 != 0;
    let modifiers = state().lock().unwrap().modifiers;
    let wanted = if modifiers.meta && modifiers.alt {
        Some(crate::dnd::DropAction::Link)
    } else if modifiers.alt {
        Some(crate::dnd::DropAction::Copy)
    } else if modifiers.meta {
        Some(crate::dnd::DropAction::Move)
    } else {
        None
    };
    let action = match wanted {
        Some(crate::dnd::DropAction::Link) if offered_link => Some(crate::dnd::DropAction::Link),
        Some(crate::dnd::DropAction::Move) if offered_move => Some(crate::dnd::DropAction::Move),
        Some(crate::dnd::DropAction::Copy) if offered_copy => Some(crate::dnd::DropAction::Copy),
        _ if offered_copy => Some(crate::dnd::DropAction::Copy),
        _ if offered_move => Some(crate::dnd::DropAction::Move),
        _ if offered_link => Some(crate::dnd::DropAction::Link),
        _ => None,
    };
    let mask = match action {
        Some(crate::dnd::DropAction::Copy) => 1,
        Some(crate::dnd::DropAction::Link) => 2,
        Some(crate::dnd::DropAction::Move) => 16,
        _ => 0,
    };
    (mask, action)
}

extern "C" fn imp_dragging_entered(this: Id, _cmd: Sel, sender: Id) -> u64 {
    unsafe {
        let pb: Id = msg!(
            sender,
            sel("draggingPasteboard"),
            unsafe extern "C" fn(Id, Sel) -> Id
        );
        if pasteboard_file_paths(pb).is_empty() {
            return 0; // NSDragOperationNone
        }
        let loc: NSPoint = msg!(
            sender,
            sel("draggingLocation"),
            unsafe extern "C" fn(Id, Sel) -> NSPoint
        );
        let p: NSPoint = msg!(
            this,
            sel("convertPoint:fromView:"),
            unsafe extern "C" fn(Id, Sel, NSPoint, Id) -> NSPoint,
            loc,
            NIL
        );
        let (mask, action) = negotiated_drag_operation(sender);
        push(Event::DragOver {
            x: p.x as i32,
            y: p.y as i32,
            action,
        });
        mask
    }
}
extern "C" fn imp_dragging_exited(_this: Id, _cmd: Sel, _sender: Id) {
    push(Event::DragLeave);
}
extern "C" fn imp_perform_drag_operation(this: Id, _cmd: Sel, sender: Id) -> Bool {
    unsafe {
        let pb: Id = msg!(
            sender,
            sel("draggingPasteboard"),
            unsafe extern "C" fn(Id, Sel) -> Id
        );
        let paths = pasteboard_file_paths(pb);
        if paths.is_empty() {
            return NO;
        }
        let loc: NSPoint = msg!(
            sender,
            sel("draggingLocation"),
            unsafe extern "C" fn(Id, Sel) -> NSPoint
        );
        let p: NSPoint = msg!(
            this,
            sel("convertPoint:fromView:"),
            unsafe extern "C" fn(Id, Sel, NSPoint, Id) -> NSPoint,
            loc,
            NIL
        );
        let (_mask, action) = negotiated_drag_operation(sender);
        push(Event::DropFiles {
            paths,
            x: p.x as i32,
            y: p.y as i32,
            action,
            // NSDragging Move is performed by the destination.
            source_deletes: false,
        });
        YES
    }
}

// Drag source.
extern "C" fn imp_dragging_source_mask(_this: Id, _cmd: Sel, _session: Id, _ctx: i64) -> u64 {
    1 // NSDragOperationCopy (move would oblige source deletion)
}
extern "C" fn imp_dragging_session_ended(
    _this: Id,
    _cmd: Sel,
    _session: Id,
    _point: NSPoint,
    operation: u64,
) {
    push(Event::DragFinished {
        accepted: operation != 0,
    });
}

/// Read `backingScaleFactor` from the window and notify the app if
/// it changed (initial read, or moved between Retina/non-Retina).
unsafe fn refresh_backing_scale(window: Id) {
    if foundation::env_scale_override().is_some() || window.is_null() {
        return;
    }
    let factor: f64 = msg!(
        window,
        sel("backingScaleFactor"),
        unsafe extern "C" fn(Id, Sel) -> f64
    );
    if factor <= 0.0 {
        return;
    }
    let scale = ScaleFactor::new(factor as f32);
    let mut st = state().lock().unwrap();
    if (scale.get() - st.scale.get()).abs() > 0.001 {
        st.scale = scale;
        crate::push_bounded(&mut st.queue, Event::ScaleChanged { scale: scale.get() });
        let (width, height) = st.size;
        crate::push_bounded(&mut st.queue, Event::Resize { width, height });
    }
}

extern "C" fn imp_view_did_change_backing(this: Id, _cmd: Sel) {
    unsafe {
        let window: Id = msg!(this, sel("window"), unsafe extern "C" fn(Id, Sel) -> Id);
        refresh_backing_scale(window);
        msg!(
            this,
            sel("setNeedsDisplay:"),
            unsafe extern "C" fn(Id, Sel, Bool),
            YES
        );
    }
}

extern "C" fn imp_window_did_change_backing(_this: Id, _cmd: Sel, note: Id) {
    unsafe {
        let window: Id = msg!(note, sel("object"), unsafe extern "C" fn(Id, Sel) -> Id);
        refresh_backing_scale(window);
    }
}

// ---------------------------------------------------------------------------
// NSTextInputClient (IME marked text)
// ---------------------------------------------------------------------------

/// NSString or NSAttributedString -> Rust string.
unsafe fn text_of(obj: Id) -> Option<String> {
    if obj.is_null() {
        return None;
    }
    let attributed_cls = cls("NSAttributedString");
    let is_attributed: Bool = msg!(
        obj,
        sel("isKindOfClass:"),
        unsafe extern "C" fn(Id, Sel, Class) -> Bool,
        attributed_cls
    );
    if is_attributed != NO {
        let string: Id = msg!(obj, sel("string"), unsafe extern "C" fn(Id, Sel) -> Id);
        rust_string(string)
    } else {
        rust_string(obj)
    }
}

extern "C" fn imp_insert_text(_this: Id, _cmd: Sel, text: Id, _range: NSRange) {
    let Some(text) = (unsafe { text_of(text) }) else {
        return;
    };
    let had_marked = {
        let mut st = state().lock().unwrap();
        let had = !st.marked.is_empty();
        st.marked.clear();
        st.marked_selected = (0, 0);
        had
    };
    if had_marked {
        push(Event::Preedit(None));
    }
    let text: String = text.chars().filter(|c| !c.is_control()).collect();
    if !text.is_empty() {
        push(Event::Text(text));
    }
}

extern "C" fn imp_set_marked_text(
    _this: Id,
    _cmd: Sel,
    text: Id,
    selected: NSRange,
    _replacement: NSRange,
) {
    let text = unsafe { text_of(text) }.unwrap_or_default();
    {
        let mut st = state().lock().unwrap();
        st.marked = text.clone();
        st.marked_selected = (selected.location, selected.length);
    }
    if text.is_empty() {
        push(Event::Preedit(None));
        return;
    }
    let cursor = utf16_to_byte(&text, (selected.location + selected.length) as usize);
    let mut composition = Composition::new(text.clone(), cursor);
    if selected.length > 0 {
        let start = utf16_to_byte(&text, selected.location as usize);
        let end = utf16_to_byte(&text, (selected.location + selected.length) as usize);
        if end > start {
            composition.selection = Some((start, end));
        }
    }
    push(Event::Preedit(Some(composition)));
}

extern "C" fn imp_unmark_text(_this: Id, _cmd: Sel) {
    let had_marked = {
        let mut st = state().lock().unwrap();
        let had = !st.marked.is_empty();
        st.marked.clear();
        st.marked_selected = (0, 0);
        had
    };
    if had_marked {
        push(Event::Preedit(None));
    }
}

extern "C" fn imp_selected_range(_this: Id, _cmd: Sel) -> NSRange {
    let st = state().lock().unwrap();
    if st.marked.is_empty() {
        NSRange {
            location: 0,
            length: 0,
        }
    } else {
        NSRange {
            location: st.marked_selected.0,
            length: st.marked_selected.1,
        }
    }
}

extern "C" fn imp_marked_range(_this: Id, _cmd: Sel) -> NSRange {
    let st = state().lock().unwrap();
    if st.marked.is_empty() {
        NSRange {
            location: NS_NOT_FOUND,
            length: 0,
        }
    } else {
        NSRange {
            location: 0,
            length: byte_to_utf16(&st.marked, st.marked.len()) as u64,
        }
    }
}

extern "C" fn imp_has_marked_text(_this: Id, _cmd: Sel) -> Bool {
    if state().lock().unwrap().marked.is_empty() {
        NO
    } else {
        YES
    }
}

extern "C" fn imp_attributed_substring(
    _this: Id,
    _cmd: Sel,
    _range: NSRange,
    actual: *mut NSRange,
) -> Id {
    if !actual.is_null() {
        unsafe {
            *actual = NSRange {
                location: NS_NOT_FOUND,
                length: 0,
            };
        }
    }
    NIL
}

extern "C" fn imp_valid_attributes(_this: Id, _cmd: Sel) -> Id {
    unsafe {
        msg!(
            cls("NSArray"),
            sel("array"),
            unsafe extern "C" fn(Id, Sel) -> Id
        )
    }
}

extern "C" fn imp_first_rect(this: Id, _cmd: Sel, _range: NSRange, actual: *mut NSRange) -> NSRect {
    if !actual.is_null() {
        unsafe {
            *actual = NSRange {
                location: NS_NOT_FOUND,
                length: 0,
            };
        }
    }
    // Candidate window anchor: the focused field's rect, converted
    // view -> window -> screen coordinates.
    let rect = state().lock().unwrap().text_input_rect;
    let Some((x, y, w, h)) = rect else {
        return NSRect::default();
    };
    let view_rect = NSRect {
        origin: NSPoint {
            x: x as f64,
            y: y as f64,
        },
        size: NSSize {
            width: w as f64,
            height: h as f64,
        },
    };
    unsafe {
        let window_rect = msg_rect(this, sel("convertRect:toView:"), view_rect, NIL);
        let window: Id = msg!(this, sel("window"), unsafe extern "C" fn(Id, Sel) -> Id);
        if window.is_null() {
            return window_rect;
        }
        msg_rect(window, sel("convertRectToScreen:"), window_rect, NIL)
    }
}

extern "C" fn imp_character_index(_this: Id, _cmd: Sel, _point: NSPoint) -> u64 {
    NS_NOT_FOUND
}

extern "C" fn imp_do_command(_this: Id, _cmd: Sel, selector: Sel) {
    let name = unsafe {
        let ptr = sel_getName(selector);
        if ptr.is_null() {
            return;
        }
        std::ffi::CStr::from_ptr(ptr).to_string_lossy().into_owned()
    };
    let modifiers = state().lock().unwrap().modifiers;
    let key = match name.as_str() {
        "insertNewline:" | "insertLineBreak:" => Key::Enter,
        "deleteBackward:" => Key::Backspace,
        "deleteForward:" => Key::Delete,
        "insertTab:" => Key::Tab,
        "insertBacktab:" => Key::Tab,
        "cancelOperation:" => Key::Escape,
        "moveLeft:" | "moveWordLeft:" => Key::Left,
        "moveRight:" | "moveWordRight:" => Key::Right,
        "moveUp:" => Key::Up,
        "moveDown:" => Key::Down,
        "moveToBeginningOfLine:"
        | "moveToBeginningOfDocument:"
        | "scrollToBeginningOfDocument:" => Key::Home,
        "moveToEndOfLine:" | "moveToEndOfDocument:" | "scrollToEndOfDocument:" => Key::End,
        "pageUp:" | "scrollPageUp:" => Key::PageUp,
        "pageDown:" | "scrollPageDown:" => Key::PageDown,
        "insertText:" => return,
        _ => return,
    };
    let mut modifiers = modifiers;
    if name == "insertBacktab:" {
        modifiers.shift = true;
    }
    push(Event::Key {
        key,
        pressed: true,
        modifiers,
    });
}

extern "C" fn imp_become_first_responder(this: Id, cmd: Sel) -> Bool {
    unsafe {
        let super_ = ObjcSuper {
            receiver: this,
            super_class: cls("NSView"),
        };
        let f: unsafe extern "C" fn(*const ObjcSuper, Sel) -> Bool =
            std::mem::transmute(objc_msgSendSuper as *const c_void);
        let ok = f(&super_, cmd);
        if ok != NO {
            let context: Id = msg!(
                this,
                sel("inputContext"),
                unsafe extern "C" fn(Id, Sel) -> Id
            );
            if !context.is_null() {
                msg!(context, sel("activate"), unsafe extern "C" fn(Id, Sel));
            }
        }
        ok
    }
}

extern "C" fn imp_resign_first_responder(this: Id, cmd: Sel) -> Bool {
    unsafe {
        let context: Id = msg!(
            this,
            sel("inputContext"),
            unsafe extern "C" fn(Id, Sel) -> Id
        );
        if !context.is_null() {
            msg!(
                context,
                sel("discardMarkedText"),
                unsafe extern "C" fn(Id, Sel)
            );
            msg!(context, sel("deactivate"), unsafe extern "C" fn(Id, Sel));
        }
        let super_ = ObjcSuper {
            receiver: this,
            super_class: cls("NSView"),
        };
        let f: unsafe extern "C" fn(*const ObjcSuper, Sel) -> Bool =
            std::mem::transmute(objc_msgSendSuper as *const c_void);
        f(&super_, cmd)
    }
}

fn register_view_class() -> Class {
    static ONCE: OnceLock<usize> = OnceLock::new();
    *ONCE.get_or_init(|| unsafe {
        let superclass = cls("NSView");
        let name = CString::new("CrabbyView").unwrap();
        let mut class = objc_allocateClassPair(superclass, name.as_ptr(), 0);
        if class.is_null() {
            // Already registered (e.g. second window attempt).
            class = cls("CrabbyView");
            return class as usize;
        }
        macro_rules! add {
            ($sel_name:expr, $imp:expr, $types:expr) => {{
                let types = CString::new($types).unwrap();
                class_addMethod(class, sel($sel_name), $imp as *mut c_void, types.as_ptr());
            }};
        }
        add!("isFlipped", imp_is_flipped, "c@:");
        add!("acceptsFirstResponder", imp_accepts_first_responder, "c@:");
        add!(
            "drawRect:",
            imp_draw_rect,
            "v@:{CGRect={CGPoint=dd}{CGSize=dd}}"
        );
        add!("setFrameSize:", imp_set_frame_size, "v@:{CGSize=dd}");
        add!("mouseDown:", imp_mouse_down, "v@:@");
        add!("mouseUp:", imp_mouse_up, "v@:@");
        add!("rightMouseDown:", imp_right_mouse_down, "v@:@");
        add!("rightMouseUp:", imp_right_mouse_up, "v@:@");
        add!("otherMouseDown:", imp_other_mouse_down, "v@:@");
        add!("otherMouseUp:", imp_other_mouse_up, "v@:@");
        add!("mouseMoved:", imp_mouse_moved, "v@:@");
        add!("mouseDragged:", imp_mouse_dragged, "v@:@");
        add!("rightMouseDragged:", imp_mouse_dragged, "v@:@");
        add!("otherMouseDragged:", imp_mouse_dragged, "v@:@");
        add!("mouseExited:", imp_mouse_exited, "v@:@");
        add!("scrollWheel:", imp_scroll_wheel, "v@:@");
        add!("keyDown:", imp_key_down, "v@:@");
        add!("keyUp:", imp_key_up, "v@:@");
        add!("flagsChanged:", imp_flags_changed, "v@:@");
        add!("windowShouldClose:", imp_window_should_close, "c@:@");
        add!("windowDidBecomeKey:", imp_window_did_become_key, "v@:@");
        add!("windowDidResignKey:", imp_window_did_resign_key, "v@:@");
        add!("draggingEntered:", imp_dragging_entered, "Q@:@");
        add!("draggingUpdated:", imp_dragging_entered, "Q@:@");
        add!("draggingExited:", imp_dragging_exited, "v@:@");
        add!("performDragOperation:", imp_perform_drag_operation, "c@:@");
        add!(
            "draggingSession:sourceOperationMaskForDraggingContext:",
            imp_dragging_source_mask,
            "Q@:@q"
        );
        add!(
            "draggingSession:endedAtPoint:operation:",
            imp_dragging_session_ended,
            "v@:@{CGPoint=dd}Q"
        );
        add!(
            "viewDidChangeBackingProperties",
            imp_view_did_change_backing,
            "v@:"
        );
        add!(
            "windowDidChangeBackingProperties:",
            imp_window_did_change_backing,
            "v@:@"
        );
        add!("becomeFirstResponder", imp_become_first_responder, "c@:");
        add!("resignFirstResponder", imp_resign_first_responder, "c@:");
        // NSTextInputClient
        add!(
            "insertText:replacementRange:",
            imp_insert_text,
            "v@:@{NSRange=QQ}"
        );
        add!(
            "setMarkedText:selectedRange:replacementRange:",
            imp_set_marked_text,
            "v@:@{NSRange=QQ}{NSRange=QQ}"
        );
        add!("unmarkText", imp_unmark_text, "v@:");
        add!("selectedRange", imp_selected_range, "{NSRange=QQ}@:");
        add!("markedRange", imp_marked_range, "{NSRange=QQ}@:");
        add!("hasMarkedText", imp_has_marked_text, "c@:");
        add!(
            "attributedSubstringForProposedRange:actualRange:",
            imp_attributed_substring,
            "@@:{NSRange=QQ}^{NSRange=QQ}"
        );
        add!("validAttributesForMarkedText", imp_valid_attributes, "@@:");
        add!(
            "firstRectForCharacterRange:actualRange:",
            imp_first_rect,
            "{CGRect={CGPoint=dd}{CGSize=dd}}@:{NSRange=QQ}^{NSRange=QQ}"
        );
        add!(
            "characterIndexForPoint:",
            imp_character_index,
            "Q@:{CGPoint=dd}"
        );
        add!("doCommandBySelector:", imp_do_command, "v@::");
        let protocol_name = CString::new("NSTextInputClient").unwrap();
        let protocol = objc_getProtocol(protocol_name.as_ptr());
        if !protocol.is_null() {
            class_addProtocol(class, protocol);
        }
        objc_registerClassPair(class);
        class as usize
    }) as Class
}

// ---------------------------------------------------------------------------
// Window
// ---------------------------------------------------------------------------

pub struct MacWindow {
    window: Id,
    view: Id,
    size: (u32, u32),
}

impl MacWindow {
    pub fn new(config: &WindowConfig) -> Result<Self, PlatformError> {
        unsafe {
            let app: Id = msg!(
                cls("NSApplication"),
                sel("sharedApplication"),
                unsafe extern "C" fn(Id, Sel) -> Id
            );
            if app.is_null() {
                return Err(PlatformError::NoDisplay(
                    "NSApplication unavailable (no GUI session?)".into(),
                ));
            }
            // NSApplicationActivationPolicyRegular = 0: Dock icon + menu bar.
            msg!(
                app,
                sel("setActivationPolicy:"),
                unsafe extern "C" fn(Id, Sel, i64),
                0
            );
            install_menu_bar(app);
            msg!(app, sel("finishLaunching"), unsafe extern "C" fn(Id, Sel));

            let rect = NSRect {
                origin: NSPoint { x: 0.0, y: 0.0 },
                size: NSSize {
                    width: config.width as f64,
                    height: config.height as f64,
                },
            };
            let window: Id = msg!(
                cls("NSWindow"),
                sel("alloc"),
                unsafe extern "C" fn(Id, Sel) -> Id
            );
            // titled | closable | miniaturizable | resizable
            let window: Id = msg!(
                window,
                sel("initWithContentRect:styleMask:backing:defer:"),
                unsafe extern "C" fn(Id, Sel, NSRect, u64, u64, Bool) -> Id,
                rect,
                1 | 2 | 4 | 8,
                2, // NSBackingStoreBuffered
                NO
            );
            if window.is_null() {
                return Err(PlatformError::NoDisplay("NSWindow creation failed".into()));
            }
            msg!(
                window,
                sel("setTitle:"),
                unsafe extern "C" fn(Id, Sel, Id),
                nsstring(&config.title)
            );
            msg!(
                window,
                sel("setAcceptsMouseMovedEvents:"),
                unsafe extern "C" fn(Id, Sel, Bool),
                YES
            );
            msg!(
                window,
                sel("setReleasedWhenClosed:"),
                unsafe extern "C" fn(Id, Sel, Bool),
                NO
            );

            let view: Id = msg!(
                register_view_class(),
                sel("alloc"),
                unsafe extern "C" fn(Id, Sel) -> Id
            );
            let view: Id = msg!(
                view,
                sel("initWithFrame:"),
                unsafe extern "C" fn(Id, Sel, NSRect) -> Id,
                rect
            );
            msg!(
                window,
                sel("setContentView:"),
                unsafe extern "C" fn(Id, Sel, Id),
                view
            );
            msg!(
                window,
                sel("setDelegate:"),
                unsafe extern "C" fn(Id, Sel, Id),
                view
            );
            // Accept file drops.
            let types: Id = msg!(
                cls("NSArray"),
                sel("arrayWithObject:"),
                unsafe extern "C" fn(Id, Sel, Id) -> Id,
                NSPasteboardTypeFileURL
            );
            msg!(
                view,
                sel("registerForDraggedTypes:"),
                unsafe extern "C" fn(Id, Sel, Id),
                types
            );
            // Tracking area for mouseExited (PointerLeave cue).
            let area: Id = msg!(
                cls("NSTrackingArea"),
                sel("alloc"),
                unsafe extern "C" fn(Id, Sel) -> Id
            );
            // mouseEnteredAndExited | mouseMoved | activeAlways | inVisibleRect
            let area: Id = msg!(
                area,
                sel("initWithRect:options:owner:userInfo:"),
                unsafe extern "C" fn(Id, Sel, NSRect, u64, Id, Id) -> Id,
                rect,
                0x01 | 0x02 | 0x80 | 0x200,
                view,
                NIL
            );
            msg!(
                view,
                sel("addTrackingArea:"),
                unsafe extern "C" fn(Id, Sel, Id),
                area
            );
            release(area);

            msg!(window, sel("center"), unsafe extern "C" fn(Id, Sel));
            msg!(
                window,
                sel("makeKeyAndOrderFront:"),
                unsafe extern "C" fn(Id, Sel, Id),
                NIL
            );
            msg!(
                window,
                sel("makeFirstResponder:"),
                unsafe extern "C" fn(Id, Sel, Id),
                view
            );
            // Layer-backed at the backing scale so AppKit does not
            // upscale the framebuffer on Retina.
            msg!(
                view,
                sel("setWantsLayer:"),
                unsafe extern "C" fn(Id, Sel, Bool),
                YES
            );
            refresh_backing_scale(window);
            let scale = state().lock().unwrap().scale;
            let layer: Id = msg!(view, sel("layer"), unsafe extern "C" fn(Id, Sel) -> Id);
            if !layer.is_null() {
                msg!(
                    layer,
                    sel("setContentsScale:"),
                    unsafe extern "C" fn(Id, Sel, f64),
                    scale.get() as f64
                );
            }
            msg!(
                app,
                sel("activateIgnoringOtherApps:"),
                unsafe extern "C" fn(Id, Sel, Bool),
                YES
            );

            let mut st = state().lock().unwrap();
            st.view = view as usize;
            st.window = window as usize;
            st.size = (config.width, config.height);
            Ok(Self {
                window,
                view,
                size: (config.width, config.height),
            })
        }
    }

    fn pump(&mut self, timeout: Duration) {
        unsafe {
            let pool: Id = msg!(
                cls("NSAutoreleasePool"),
                sel("alloc"),
                unsafe extern "C" fn(Id, Sel) -> Id
            );
            let pool: Id = msg!(pool, sel("init"), unsafe extern "C" fn(Id, Sel) -> Id);
            let app: Id = msg!(
                cls("NSApplication"),
                sel("sharedApplication"),
                unsafe extern "C" fn(Id, Sel) -> Id
            );
            let date: Id = msg!(
                cls("NSDate"),
                sel("dateWithTimeIntervalSinceNow:"),
                unsafe extern "C" fn(Id, Sel, f64) -> Id,
                timeout.as_secs_f64()
            );
            let event: Id = msg!(
                app,
                sel("nextEventMatchingMask:untilDate:inMode:dequeue:"),
                unsafe extern "C" fn(Id, Sel, u64, Id, Id, Bool) -> Id,
                u64::MAX, // NSEventMaskAny
                date,
                NSDefaultRunLoopMode,
                YES
            );
            if !event.is_null() {
                msg!(
                    app,
                    sel("sendEvent:"),
                    unsafe extern "C" fn(Id, Sel, Id),
                    event
                );
                msg!(app, sel("updateWindows"), unsafe extern "C" fn(Id, Sel));
            }
            msg!(pool, sel("drain"), unsafe extern "C" fn(Id, Sel));
        }
    }
}

/// Minimal menu bar: app menu with Quit (Cmd+Q). Without a menu bar
/// a bundled app still runs, but Cmd+Q and the app name are missing.
unsafe fn install_menu_bar(app: Id) {
    let menubar: Id = msg!(
        cls("NSMenu"),
        sel("alloc"),
        unsafe extern "C" fn(Id, Sel) -> Id
    );
    let menubar: Id = msg!(menubar, sel("init"), unsafe extern "C" fn(Id, Sel) -> Id);
    let app_item: Id = msg!(
        cls("NSMenuItem"),
        sel("alloc"),
        unsafe extern "C" fn(Id, Sel) -> Id
    );
    let app_item: Id = msg!(app_item, sel("init"), unsafe extern "C" fn(Id, Sel) -> Id);
    let app_menu: Id = msg!(
        cls("NSMenu"),
        sel("alloc"),
        unsafe extern "C" fn(Id, Sel) -> Id
    );
    let app_menu: Id = msg!(
        app_menu,
        sel("initWithTitle:"),
        unsafe extern "C" fn(Id, Sel, Id) -> Id,
        nsstring("CrabbyFiles")
    );
    msg!(
        app_menu,
        sel("addItemWithTitle:action:keyEquivalent:"),
        unsafe extern "C" fn(Id, Sel, Id, Sel, Id) -> Id,
        nsstring("Quit CrabbyFiles"),
        sel("terminate:"),
        nsstring("q")
    );
    msg!(
        app_item,
        sel("setSubmenu:"),
        unsafe extern "C" fn(Id, Sel, Id),
        app_menu
    );
    msg!(
        menubar,
        sel("addItem:"),
        unsafe extern "C" fn(Id, Sel, Id),
        app_item
    );
    msg!(
        app,
        sel("setMainMenu:"),
        unsafe extern "C" fn(Id, Sel, Id),
        menubar
    );
}

impl Window for MacWindow {
    fn native_handle(&self) -> Option<super::NativeHandle> {
        Some(super::NativeHandle::Cocoa {
            ns_window: self.window,
            ns_view: self.view,
        })
    }
    fn next_event(&mut self, timeout: Duration) -> Option<Event> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(event) = state().lock().unwrap().queue.pop_front() {
                if let Event::Resize { width, height } = event {
                    self.size = (width, height);
                }
                return Some(event);
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            // Pump in short slices: one AppKit event can queue
            // several of ours, and a wakeup can queue none.
            self.pump((deadline - now).min(Duration::from_millis(50)));
        }
    }

    fn present(&mut self, framebuffer: &[u32], width: u32, height: u32) {
        // ARGB8888 -> RGBA bytes for NSBitmapImageRep.
        let Some(pixels) = crate::framebuffer_pixels(width, height, framebuffer.len()) else {
            return;
        };
        let mut rgba = vec![0u8; pixels * 4];
        for (i, px) in framebuffer.iter().take(pixels).enumerate() {
            rgba[i * 4] = (px >> 16) as u8;
            rgba[i * 4 + 1] = (px >> 8) as u8;
            rgba[i * 4 + 2] = *px as u8;
            rgba[i * 4 + 3] = (px >> 24) as u8;
        }
        state().lock().unwrap().frame = Some((Arc::new(rgba), width, height));
        unsafe {
            msg!(
                self.view,
                sel("setNeedsDisplay:"),
                unsafe extern "C" fn(Id, Sel, Bool),
                YES
            );
            // Draw now rather than waiting for the run loop, so
            // present() semantics match the other backends.
            msg!(
                self.view,
                sel("displayIfNeeded"),
                unsafe extern "C" fn(Id, Sel)
            );
        }
    }

    fn set_title(&mut self, title: &str) {
        unsafe {
            msg!(
                self.window,
                sel("setTitle:"),
                unsafe extern "C" fn(Id, Sel, Id),
                nsstring(&crate::sanitize_window_title(title))
            );
        }
    }

    fn set_min_size(&mut self, width: u32, height: u32) {
        // NSWindow contentMinSize is in points (logical
        // units), matching the trait's logical size; AppKit
        // refuses live-resize below it.
        unsafe {
            msg!(
                self.window,
                sel("setContentMinSize:"),
                unsafe extern "C" fn(Id, Sel, NSSize),
                NSSize {
                    width: f64::from(width.max(1)),
                    height: f64::from(height.max(1)),
                }
            );
        }
    }

    fn focus(&mut self) {
        unsafe {
            // Un-minimize from the Dock, bring to front, and
            // activate the app (we are not the active app when a
            // second launch forwards to us).
            msg!(
                self.window,
                sel("deminiaturize:"),
                unsafe extern "C" fn(Id, Sel, Id),
                NIL
            );
            msg!(
                self.window,
                sel("makeKeyAndOrderFront:"),
                unsafe extern "C" fn(Id, Sel, Id),
                NIL
            );
            let app: Id = msg!(
                cls("NSApplication"),
                sel("sharedApplication"),
                unsafe extern "C" fn(Id, Sel) -> Id
            );
            msg!(
                app,
                sel("activateIgnoringOtherApps:"),
                unsafe extern "C" fn(Id, Sel, Bool),
                YES
            );
        }
    }

    fn size(&self) -> (u32, u32) {
        self.size
    }

    fn scale_factor(&self) -> f32 {
        state().lock().unwrap().scale.get()
    }

    fn set_text_input_rect(&mut self, rect: Option<(f32, f32, f32, f32)>) {
        {
            let mut st = state().lock().unwrap();
            if rect == st.text_input_rect {
                return;
            }
            st.text_input_rect = rect;
        }
        unsafe {
            let context: Id = msg!(
                self.view,
                sel("inputContext"),
                unsafe extern "C" fn(Id, Sel) -> Id
            );
            if context.is_null() {
                return;
            }
            if rect.is_none() {
                msg!(
                    context,
                    sel("discardMarkedText"),
                    unsafe extern "C" fn(Id, Sel)
                );
            }
            msg!(
                context,
                sel("invalidateCharacterCoordinates"),
                unsafe extern "C" fn(Id, Sel)
            );
        }
    }

    fn set_cursor(&mut self, shape: CursorShape) {
        let name = match shape {
            CursorShape::Default => "arrowCursor",
            CursorShape::Pointer => "pointingHandCursor",
            CursorShape::Text => "IBeamCursor",
            CursorShape::Move => "closedHandCursor",
            CursorShape::ResizeHorizontal => "resizeLeftRightCursor",
            CursorShape::ResizeVertical => "resizeUpDownCursor",
            CursorShape::ResizeDiagonal => "arrowCursor",
            CursorShape::NotAllowed => "operationNotAllowedCursor",
            CursorShape::Wait => "arrowCursor",
            CursorShape::Crosshair => "crosshairCursor",
        };
        unsafe {
            let cursor: Id = msg!(
                cls("NSCursor"),
                sel(name),
                unsafe extern "C" fn(Id, Sel) -> Id
            );
            if !cursor.is_null() {
                msg!(cursor, sel("set"), unsafe extern "C" fn(Id, Sel));
            }
        }
    }

    fn set_clipboard_text(&mut self, text: String) {
        if text.len() > crate::clipboard::MAX_CLIPBOARD_BYTES {
            return;
        }
        unsafe {
            let pb: Id = msg!(
                cls("NSPasteboard"),
                sel("generalPasteboard"),
                unsafe extern "C" fn(Id, Sel) -> Id
            );
            msg!(
                pb,
                sel("clearContents"),
                unsafe extern "C" fn(Id, Sel) -> i64
            );
            msg!(
                pb,
                sel("setString:forType:"),
                unsafe extern "C" fn(Id, Sel, Id, Id) -> Bool,
                nsstring(&text),
                NSPasteboardTypeString
            );
        }
    }

    fn set_clipboard_files(&mut self, paths: &[PathBuf], cut: bool) {
        if paths.is_empty() {
            return;
        }
        unsafe {
            let pb: Id = msg!(
                cls("NSPasteboard"),
                sel("generalPasteboard"),
                unsafe extern "C" fn(Id, Sel) -> Id
            );
            // Multi-type ownership: NSFilenamesPboardType (Finder
            // and legacy apps), plain string paths, and our
            // private marker carrying the cut flag — the macOS
            // pasteboard itself has no cut effect (Finder's
            // move-on-paste is a paste-time modifier), so cut is
            // preserved for CrabbyFiles paste and honestly copy
            // for other apps.
            let filenames_type = nsstring("NSFilenamesPboardType");
            let marker_type = nsstring(crate::clipboard::CRABBY_CLIP_TARGET);
            let types: Id = msg!(
                cls("NSMutableArray"),
                sel("array"),
                unsafe extern "C" fn(Id, Sel) -> Id
            );
            for ty in [filenames_type, NSPasteboardTypeString, marker_type] {
                msg!(
                    types,
                    sel("addObject:"),
                    unsafe extern "C" fn(Id, Sel, Id),
                    ty
                );
            }
            msg!(
                pb,
                sel("declareTypes:owner:"),
                unsafe extern "C" fn(Id, Sel, Id, Id) -> i64,
                types,
                NIL
            );
            let filenames: Id = msg!(
                cls("NSMutableArray"),
                sel("array"),
                unsafe extern "C" fn(Id, Sel) -> Id
            );
            for path in paths.iter().take(crate::dnd::MAX_DROP_PATHS) {
                msg!(
                    filenames,
                    sel("addObject:"),
                    unsafe extern "C" fn(Id, Sel, Id),
                    nsstring(&path.display().to_string())
                );
            }
            msg!(
                pb,
                sel("setPropertyList:forType:"),
                unsafe extern "C" fn(Id, Sel, Id, Id) -> Bool,
                filenames,
                filenames_type
            );
            let plain = paths
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join("\n");
            msg!(
                pb,
                sel("setString:forType:"),
                unsafe extern "C" fn(Id, Sel, Id, Id) -> Bool,
                nsstring(&plain),
                NSPasteboardTypeString
            );
            msg!(
                pb,
                sel("setString:forType:"),
                unsafe extern "C" fn(Id, Sel, Id, Id) -> Bool,
                nsstring(&crate::clipboard::encode_marker(paths, cut)),
                marker_type
            );
        }
    }

    fn request_clipboard_files(&mut self) {
        unsafe {
            let pb: Id = msg!(
                cls("NSPasteboard"),
                sel("generalPasteboard"),
                unsafe extern "C" fn(Id, Sel) -> Id
            );
            // Our marker first (cut preserved), then Finder file
            // URLs as a copy marker, then plain text.
            let marker: Id = msg!(
                pb,
                sel("stringForType:"),
                unsafe extern "C" fn(Id, Sel, Id) -> Id,
                nsstring(crate::clipboard::CRABBY_CLIP_TARGET)
            );
            if let Some(text) = rust_string(marker) {
                if text.starts_with("crabbyfiles-clipboard-v1:") {
                    push(Event::PasteText(text));
                    return;
                }
            }
            let paths = pasteboard_file_paths(pb);
            if !paths.is_empty() {
                push(Event::PasteText(crate::clipboard::encode_marker(
                    &paths, false,
                )));
                return;
            }
        }
        self.request_clipboard_text();
    }

    fn request_clipboard_text(&mut self) {
        unsafe {
            let pb: Id = msg!(
                cls("NSPasteboard"),
                sel("generalPasteboard"),
                unsafe extern "C" fn(Id, Sel) -> Id
            );
            // Files copied in Finder arrive as file URLs; deliver
            // them as newline-separated paths (the app's paste
            // parser accepts plain paths).
            let paths = pasteboard_file_paths(pb);
            if !paths.is_empty() {
                let text = paths
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join("\n");
                push(Event::PasteText(text));
                return;
            }
            let s: Id = msg!(
                pb,
                sel("stringForType:"),
                unsafe extern "C" fn(Id, Sel, Id) -> Id,
                NSPasteboardTypeString
            );
            push(Event::PasteText(rust_string(s).unwrap_or_default()));
        }
    }

    fn request_clipboard_image(&mut self) {
        unsafe {
            let pb: Id = msg!(
                cls("NSPasteboard"),
                sel("generalPasteboard"),
                unsafe extern "C" fn(Id, Sel) -> Id
            );
            for (ty, mime) in [
                (NSPasteboardTypePNG, "image/png"),
                (NSPasteboardTypeTIFF, "image/tiff"),
            ] {
                let data: Id = msg!(
                    pb,
                    sel("dataForType:"),
                    unsafe extern "C" fn(Id, Sel, Id) -> Id,
                    ty
                );
                if !data.is_null() {
                    let len: u64 = msg!(data, sel("length"), unsafe extern "C" fn(Id, Sel) -> u64);
                    let bytes: *const u8 = msg!(
                        data,
                        sel("bytes"),
                        unsafe extern "C" fn(Id, Sel) -> *const u8
                    );
                    if len > 0
                        && len as usize <= crate::clipboard::MAX_CLIPBOARD_BYTES
                        && !bytes.is_null()
                    {
                        let vec = std::slice::from_raw_parts(bytes, len as usize).to_vec();
                        push(Event::PasteImage {
                            mime: mime.into(),
                            bytes: vec,
                        });
                        return;
                    }
                }
            }
            push(Event::PasteImage {
                mime: String::new(),
                bytes: Vec::new(),
            });
        }
    }

    fn file_drag_support(&self) -> crate::dnd::DragOutSupport {
        crate::dnd::DragOutSupport::Supported {
            protocol: crate::dnd::DragProtocol::NsDraggingSession,
            actions: &crate::dnd::OFFERED_ACTIONS,
        }
    }

    fn start_file_drag(&mut self, paths: &[PathBuf]) -> crate::dnd::DragStartOutcome {
        if paths.is_empty() {
            return crate::dnd::DragStartOutcome::Rejected {
                reason: "nothing to drag",
            };
        }
        let (event, pos) = {
            let st = state().lock().unwrap();
            (st.last_mouse_event as Id, st.last_mouse_pos)
        };
        if event.is_null() {
            return crate::dnd::DragStartOutcome::Rejected {
                reason: "no mouse event to begin the dragging session",
            };
        }
        unsafe {
            let items: Id = msg!(
                cls("NSMutableArray"),
                sel("array"),
                unsafe extern "C" fn(Id, Sel) -> Id
            );
            for path in paths.iter().take(crate::dnd::MAX_DROP_PATHS) {
                let url: Id = msg!(
                    cls("NSURL"),
                    sel("fileURLWithPath:"),
                    unsafe extern "C" fn(Id, Sel, Id) -> Id,
                    nsstring(&path.display().to_string())
                );
                let item: Id = msg!(
                    cls("NSDraggingItem"),
                    sel("alloc"),
                    unsafe extern "C" fn(Id, Sel) -> Id
                );
                let item: Id = msg!(
                    item,
                    sel("initWithPasteboardWriter:"),
                    unsafe extern "C" fn(Id, Sel, Id) -> Id,
                    url
                );
                if item.is_null() {
                    continue;
                }
                let frame = NSRect {
                    origin: NSPoint {
                        x: pos.0 as f64,
                        y: pos.1 as f64,
                    },
                    size: NSSize {
                        width: 32.0,
                        height: 32.0,
                    },
                };
                msg!(
                    item,
                    sel("setDraggingFrame:contents:"),
                    unsafe extern "C" fn(Id, Sel, NSRect, Id),
                    frame,
                    NIL
                );
                msg!(
                    items,
                    sel("addObject:"),
                    unsafe extern "C" fn(Id, Sel, Id),
                    item
                );
                release(item);
            }
            let session: Id = msg!(
                self.view,
                sel("beginDraggingSessionWithItems:event:source:"),
                unsafe extern "C" fn(Id, Sel, Id, Id, Id) -> Id,
                items,
                event,
                self.view
            );
            if session.is_null() {
                crate::dnd::DragStartOutcome::Rejected {
                    reason: "NSDraggingSession could not be created",
                }
            } else {
                crate::dnd::DragStartOutcome::Started {
                    protocol: crate::dnd::DragProtocol::NsDraggingSession,
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Shell helpers used by super::shell on macOS
// ---------------------------------------------------------------------------

/// NSWorkspace open: file/folder with its default handler.
pub fn open_path(path: &std::path::Path) -> std::io::Result<()> {
    if path.as_os_str().is_empty() || path.to_string_lossy().contains('\0') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "empty or NUL-bearing path",
        ));
    }
    unsafe {
        let workspace: Id = msg!(
            cls("NSWorkspace"),
            sel("sharedWorkspace"),
            unsafe extern "C" fn(Id, Sel) -> Id
        );
        let url: Id = msg!(
            cls("NSURL"),
            sel("fileURLWithPath:"),
            unsafe extern "C" fn(Id, Sel, Id) -> Id,
            nsstring(&path.display().to_string())
        );
        let ok: Bool = msg!(
            workspace,
            sel("openURL:"),
            unsafe extern "C" fn(Id, Sel, Id) -> Bool,
            url
        );
        if ok != NO {
            Ok(())
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "NSWorkspace could not open the path".to_string(),
            ))
        }
    }
}

/// NSWorkspace open for an http(s) URL (system browser).
pub fn open_url(url: &str) -> std::io::Result<()> {
    crate::shell::validate_http_url(url)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    unsafe {
        let workspace: Id = msg!(
            cls("NSWorkspace"),
            sel("sharedWorkspace"),
            unsafe extern "C" fn(Id, Sel) -> Id
        );
        let ns_url: Id = msg!(
            cls("NSURL"),
            sel("URLWithString:"),
            unsafe extern "C" fn(Id, Sel, Id) -> Id,
            nsstring(url)
        );
        if ns_url.is_null() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "malformed URL",
            ));
        }
        let ok: Bool = msg!(
            workspace,
            sel("openURL:"),
            unsafe extern "C" fn(Id, Sel, Id) -> Bool,
            ns_url
        );
        if ok != NO {
            Ok(())
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "NSWorkspace could not open the URL",
            ))
        }
    }
}

/// NSSearchPathDirectory lookup (Desktop/Documents/Downloads/...).
pub fn search_path_directory(directory: u64) -> Option<PathBuf> {
    unsafe {
        let fm: Id = msg!(
            cls("NSFileManager"),
            sel("defaultManager"),
            unsafe extern "C" fn(Id, Sel) -> Id
        );
        let urls: Id = msg!(
            fm,
            sel("URLsForDirectory:inDomains:"),
            unsafe extern "C" fn(Id, Sel, u64, u64) -> Id,
            directory,
            1, // NSUserDomainMask
        );
        if urls.is_null() {
            return None;
        }
        let count: u64 = msg!(urls, sel("count"), unsafe extern "C" fn(Id, Sel) -> u64);
        if count == 0 {
            return None;
        }
        let url: Id = msg!(
            urls,
            sel("objectAtIndex:"),
            unsafe extern "C" fn(Id, Sel, u64) -> Id,
            0
        );
        let path: Id = msg!(url, sel("path"), unsafe extern "C" fn(Id, Sel) -> Id);
        rust_string(path)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute() && p.as_os_str().len() <= 4096)
    }
}

pub fn home_directory() -> Option<PathBuf> {
    unsafe {
        rust_string(NSHomeDirectory())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute() && p.as_os_str().len() <= 4096)
    }
}

/// NSFileManager trashItemAtURL — the real macOS Trash.
pub fn trash_paths(paths: &[PathBuf]) -> std::io::Result<()> {
    if paths.len() > crate::shell::MAX_RECYCLE_PATHS {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "too many paths to trash at once",
        ));
    }
    for path in paths {
        if path.as_os_str().is_empty() || path.parent().is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to trash an empty path or filesystem root",
            ));
        }
    }
    unsafe {
        let fm: Id = msg!(
            cls("NSFileManager"),
            sel("defaultManager"),
            unsafe extern "C" fn(Id, Sel) -> Id
        );
        for path in paths {
            let url: Id = msg!(
                cls("NSURL"),
                sel("fileURLWithPath:"),
                unsafe extern "C" fn(Id, Sel, Id) -> Id,
                nsstring(&path.display().to_string())
            );
            let mut error: Id = NIL;
            let ok: Bool = msg!(
                fm,
                sel("trashItemAtURL:resultingItemURL:error:"),
                unsafe extern "C" fn(Id, Sel, Id, *mut Id, *mut Id) -> Bool,
                url,
                std::ptr::null_mut(),
                &mut error
            );
            if ok == NO {
                let detail = if error.is_null() {
                    "unknown error".to_string()
                } else {
                    let desc: Id = msg!(
                        error,
                        sel("localizedDescription"),
                        unsafe extern "C" fn(Id, Sel) -> Id
                    );
                    rust_string(desc).unwrap_or_else(|| "unknown error".into())
                };
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    format!("could not trash a path: {detail}"),
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modifier_flags_map() {
        let mods = modifiers_from_flags((1 << 17) | (1 << 20));
        assert!(mods.shift && mods.meta && !mods.ctrl && !mods.alt);
        assert!(mods.primary()); // Cmd is the primary shortcut key
    }

    #[test]
    fn key_codes_map() {
        assert_eq!(key_from_code(36), Some(Key::Enter));
        assert_eq!(key_from_code(53), Some(Key::Escape));
        assert_eq!(key_from_code(123), Some(Key::Left));
        assert_eq!(key_from_code(122), Some(Key::F(1)));
        assert_eq!(key_from_code(0), None); // 'a' goes through characters
    }
}
