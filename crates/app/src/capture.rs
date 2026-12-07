//! Server-side input capture using `rdev`'s global grab.
//!
//! Unlike a passive listener, `grab` lets us **consume** events so the local
//! machine does not react while control has been handed to the remote client —
//! this is what turns ShareCursor from an input *mirror* into a real KVM.
//!
//! A toggle hotkey ([`TOGGLE_KEY`]) flips the shared `active` flag:
//!  * **active**   → events are forwarded to the client and swallowed locally.
//!  * **inactive** → events pass straight through to this machine, nothing sent.
//!
//! We forward **relative** deltas so the client's cursor tracks motion without
//! coupling to screen geometry. On non-macOS platforms those come from
//! successive absolute positions; on macOS the cursor is frozen and hidden, and
//! the raw HID delta carried by each event is used instead (see `mac_cursor`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, OnceLock};

use rdev::{Event, EventType};
use sharecursor_protocol::{Edge, InputEvent, MouseButton};

use crate::control::{Control, EDGE_COOLDOWN};
use crate::edge::{DesktopBounds, EdgeConfig};
use crate::keymap;

/// Hotkey that toggles whether control is on the remote client.
pub const TOGGLE_KEY: rdev::Key = rdev::Key::F12;

// macOS cursor capture (the Deskflow technique). Lets the local cursor "leave"
// this screen (extend, not mirror) while the client has control:
//  * hide it from a background app via the private `SetsCursorInBackground`,
//  * park it at the screen centre and DECOUPLE it from the physical mouse
//    (`CGAssociateMouseAndMouseCursorPosition(false)`), so it cannot drift over
//    local UI (hover highlights / "ghosting") or wander onto another display,
//  * read the raw HID delta carried by each event and forward that.
//
// Without the decoupling the hidden cursor still moves with the mouse, hovering
// over menu items, buttons, the Dock, etc. — which is visible even though the
// pointer itself is hidden.
#[cfg(target_os = "macos")]
mod mac_cursor {
    use std::os::raw::{c_char, c_void};

    #[repr(C)]
    pub struct CGPoint {
        pub x: f64,
        pub y: f64,
    }
    type CFTypeRef = *const c_void;
    type CFStringRef = *const c_void;

    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGMainDisplayID() -> u32;
        fn CGWarpMouseCursorPosition(p: CGPoint) -> i32;
        fn CGDisplayHideCursor(display: u32) -> i32;
        fn CGDisplayShowCursor(display: u32) -> i32;
        fn CGAssociateMouseAndMouseCursorPosition(connected: bool) -> i32;
        fn CGSetLocalEventsSuppressionInterval(seconds: f64) -> i32;
        fn _CGSDefaultConnection() -> i32;
        fn CGSSetConnectionProperty(
            cid: i32,
            target: i32,
            key: CFStringRef,
            value: CFTypeRef,
        ) -> i32;
    }
    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFStringCreateWithCString(
            alloc: *const c_void,
            s: *const c_char,
            enc: u32,
        ) -> CFStringRef;
        fn CFRelease(cf: CFTypeRef);
        static kCFBooleanTrue: CFTypeRef;
    }

    pub fn zero_suppression() {
        unsafe {
            CGSetLocalEventsSuppressionInterval(0.0);
        }
    }
    pub fn warp_to(x: f64, y: f64) {
        unsafe {
            CGWarpMouseCursorPosition(CGPoint { x, y });
        }
    }
    /// Park the cursor at `(x, y)`, hide it, and decouple it from the physical
    /// mouse. While decoupled the cursor is frozen in place: it cannot move, so
    /// it cannot trigger hover effects on local UI or appear on another display.
    /// Mouse motion is still delivered to our event tap (with raw HID deltas).
    pub fn hide_cursor_at(x: f64, y: f64) {
        if CURSOR_HIDDEN.swap(true, std::sync::atomic::Ordering::SeqCst) {
            // Already hidden — just make sure it stays parked and frozen.
            warp_to(x, y);
            unsafe {
                CGAssociateMouseAndMouseCursorPosition(false);
            }
            return;
        }
        set_bg_cursor_property();
        let hide_err = unsafe { CGDisplayHideCursor(CGMainDisplayID()) };
        if hide_err != 0 {
            // Usually a missing Accessibility/Input Monitoring grant.
            tracing::warn!(
                error = hide_err,
                "CGDisplayHideCursor failed; the local cursor may stay visible"
            );
        }
        warp_to(x, y);
        unsafe {
            CGAssociateMouseAndMouseCursorPosition(false);
        }
    }
    fn set_bg_cursor_property() {
        unsafe {
            let key = CFStringCreateWithCString(
                std::ptr::null(),
                c"SetsCursorInBackground".as_ptr(),
                0, // kCFStringEncodingMacRoman
            );
            if !key.is_null() {
                let conn = _CGSDefaultConnection();
                CGSSetConnectionProperty(conn, conn, key, kCFBooleanTrue);
                CFRelease(key);
            }
        }
    }
    static CURSOR_HIDDEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    pub fn show_cursor() {
        if !CURSOR_HIDDEN.swap(false, std::sync::atomic::Ordering::SeqCst) {
            // Even if we never hid it, make sure a previous session's freeze is
            // not still in effect.
            unsafe {
                CGAssociateMouseAndMouseCursorPosition(true);
            }
            return;
        }
        set_bg_cursor_property();
        unsafe {
            CGDisplayShowCursor(CGMainDisplayID());
            CGAssociateMouseAndMouseCursorPosition(true);
        }
    }
    /// Show the cursor, move it to `(x, y)`, then reconnect it to the mouse.
    /// Order matters: re-associating before the warp leaves the cursor briefly
    /// unresponsive (see GLFW issue #1962), so warp first, associate last.
    pub fn restore_at(x: f64, y: f64) {
        if CURSOR_HIDDEN.swap(false, std::sync::atomic::Ordering::SeqCst) {
            set_bg_cursor_property();
            unsafe {
                CGDisplayShowCursor(CGMainDisplayID());
            }
        }
        warp_to(x, y);
        unsafe {
            CGAssociateMouseAndMouseCursorPosition(true);
        }
    }
    /// Reconnect the mouse to the cursor without touching visibility. Called at
    /// capture startup in case a previous run died while the cursor was frozen.
    pub fn ensure_associated() {
        unsafe {
            CGAssociateMouseAndMouseCursorPosition(true);
        }
    }
}

/// Native macOS `CGEventTap` capture replacing `rdev::grab` on macOS.
///
/// Why: `rdev 0.5.3` omits `LeftMouseDragged`, `RightMouseDragged`,
/// `OtherMouseDragged`, and `OtherMouseDown/Up` from its `convert()` match,
/// silently dropping ALL mouse movement while a button is held (breaking
/// long-press screenshots, window dragging, and text selection). It also does
/// not re-enable the tap on `kCGEventTapDisabledByTimeout`.
#[cfg(target_os = "macos")]
mod mac_grab {
    use std::os::raw::c_void;
    use std::sync::atomic::{AtomicPtr, Ordering};
    use std::time::SystemTime;

    use rdev::{Button, Event, EventType, Key};

    use super::mac_cursor::CGPoint;

    type CGEventRef = *mut c_void;
    type CGEventTapProxy = *mut c_void;
    type CFMachPortRef = *mut c_void;
    type CFRunLoopSourceRef = *mut c_void;
    type CFRunLoopRef = *mut c_void;
    type CFStringRef = *const c_void;

    const K_CG_EVENT_LEFT_MOUSE_DOWN: u32 = 1;
    const K_CG_EVENT_LEFT_MOUSE_UP: u32 = 2;
    const K_CG_EVENT_RIGHT_MOUSE_DOWN: u32 = 3;
    const K_CG_EVENT_RIGHT_MOUSE_UP: u32 = 4;
    const K_CG_EVENT_MOUSE_MOVED: u32 = 5;
    const K_CG_EVENT_LEFT_MOUSE_DRAGGED: u32 = 6;
    const K_CG_EVENT_RIGHT_MOUSE_DRAGGED: u32 = 7;
    const K_CG_EVENT_KEY_DOWN: u32 = 10;
    const K_CG_EVENT_KEY_UP: u32 = 11;
    const K_CG_EVENT_FLAGS_CHANGED: u32 = 12;
    const K_CG_EVENT_SCROLL_WHEEL: u32 = 22;
    const K_CG_EVENT_OTHER_MOUSE_DOWN: u32 = 25;
    const K_CG_EVENT_OTHER_MOUSE_UP: u32 = 26;
    const K_CG_EVENT_OTHER_MOUSE_DRAGGED: u32 = 27;
    const K_CG_EVENT_TAP_DISABLED_BY_TIMEOUT: u32 = 0xFFFF_FFFE;
    const K_CG_EVENT_TAP_DISABLED_BY_USER_INPUT: u32 = 0xFFFF_FFFF;

    const K_CG_MOUSE_EVENT_BUTTON_NUMBER: u32 = 3;
    const K_CG_MOUSE_EVENT_DELTA_X: u32 = 4;
    const K_CG_MOUSE_EVENT_DELTA_Y: u32 = 5;
    const K_CG_KEYBOARD_EVENT_KEYCODE: u32 = 9;
    const K_CG_SCROLL_WHEEL_DELTA_AXIS_1: u32 = 96;
    const K_CG_SCROLL_WHEEL_DELTA_AXIS_2: u32 = 97;

    const EVENT_MASK: u64 = (1 << K_CG_EVENT_LEFT_MOUSE_DOWN)
        | (1 << K_CG_EVENT_LEFT_MOUSE_UP)
        | (1 << K_CG_EVENT_RIGHT_MOUSE_DOWN)
        | (1 << K_CG_EVENT_RIGHT_MOUSE_UP)
        | (1 << K_CG_EVENT_MOUSE_MOVED)
        | (1 << K_CG_EVENT_LEFT_MOUSE_DRAGGED)
        | (1 << K_CG_EVENT_RIGHT_MOUSE_DRAGGED)
        | (1 << K_CG_EVENT_KEY_DOWN)
        | (1 << K_CG_EVENT_KEY_UP)
        | (1 << K_CG_EVENT_FLAGS_CHANGED)
        | (1 << K_CG_EVENT_SCROLL_WHEEL)
        | (1 << K_CG_EVENT_OTHER_MOUSE_DOWN)
        | (1 << K_CG_EVENT_OTHER_MOUSE_UP)
        | (1 << K_CG_EVENT_OTHER_MOUSE_DRAGGED);

    type TapCallback = unsafe extern "C" fn(
        proxy: CGEventTapProxy,
        ev_type: u32,
        event: CGEventRef,
        user_info: *mut c_void,
    ) -> CGEventRef;

    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGEventTapCreate(
            tap: u32,
            place: u32,
            options: u32,
            events_of_interest: u64,
            callback: TapCallback,
            user_info: *mut c_void,
        ) -> CFMachPortRef;
        fn CGEventTapEnable(tap: CFMachPortRef, enable: bool);
        fn CGEventGetLocation(event: *const c_void) -> CGPoint;
        fn CGEventGetIntegerValueField(event: CGEventRef, field: u32) -> i64;
        fn CGEventGetDoubleValueField(event: CGEventRef, field: u32) -> f64;
        fn CGEventGetFlags(event: CGEventRef) -> u64;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFMachPortCreateRunLoopSource(
            allocator: *const c_void,
            port: CFMachPortRef,
            order: isize,
        ) -> CFRunLoopSourceRef;
        fn CFRunLoopGetCurrent() -> CFRunLoopRef;
        fn CFRunLoopAddSource(rl: CFRunLoopRef, source: CFRunLoopSourceRef, mode: CFStringRef);
        fn CFRunLoopRun();
        static kCFRunLoopCommonModes: CFStringRef;
    }

    /// `(event, raw HID delta)` — the delta is `Some` for mouse-move and
    /// mouse-drag events and stays valid even while the cursor is frozen.
    type TapCallbackFn = dyn Fn(Event, Option<(f64, f64)>) -> Option<Event>;

    struct TapContext {
        callback: Box<TapCallbackFn>,
        tap: AtomicPtr<c_void>,
    }

    fn key_from_code(code: u16) -> Key {
        match code {
            0 => Key::KeyA,
            1 => Key::KeyS,
            2 => Key::KeyD,
            3 => Key::KeyF,
            4 => Key::KeyH,
            5 => Key::KeyG,
            6 => Key::KeyZ,
            7 => Key::KeyX,
            8 => Key::KeyC,
            9 => Key::KeyV,
            11 => Key::KeyB,
            12 => Key::KeyQ,
            13 => Key::KeyW,
            14 => Key::KeyE,
            15 => Key::KeyR,
            16 => Key::KeyY,
            17 => Key::KeyT,
            18 => Key::Num1,
            19 => Key::Num2,
            20 => Key::Num3,
            21 => Key::Num4,
            22 => Key::Num6,
            23 => Key::Num5,
            24 => Key::Equal,
            25 => Key::Num9,
            26 => Key::Num7,
            27 => Key::Minus,
            28 => Key::Num8,
            29 => Key::Num0,
            30 => Key::RightBracket,
            31 => Key::KeyO,
            32 => Key::KeyU,
            33 => Key::LeftBracket,
            34 => Key::KeyI,
            35 => Key::KeyP,
            36 => Key::Return,
            37 => Key::KeyL,
            38 => Key::KeyJ,
            39 => Key::Quote,
            40 => Key::KeyK,
            41 => Key::SemiColon,
            42 => Key::BackSlash,
            43 => Key::Comma,
            44 => Key::Slash,
            45 => Key::KeyN,
            46 => Key::KeyM,
            47 => Key::Dot,
            48 => Key::Tab,
            49 => Key::Space,
            50 => Key::BackQuote,
            51 => Key::Backspace,
            53 => Key::Escape,
            54 => Key::MetaRight,
            55 => Key::MetaLeft,
            56 => Key::ShiftLeft,
            57 => Key::CapsLock,
            58 => Key::Alt,
            59 => Key::ControlLeft,
            60 => Key::ShiftRight,
            61 => Key::AltGr,
            62 => Key::ControlRight,
            63 => Key::Function,
            96 => Key::F5,
            97 => Key::F6,
            98 => Key::F7,
            99 => Key::F3,
            100 => Key::F8,
            101 => Key::F9,
            103 => Key::F11,
            109 => Key::F10,
            111 => Key::F12,
            115 => Key::Home,
            116 => Key::PageUp,
            117 => Key::Delete,
            118 => Key::F4,
            119 => Key::End,
            120 => Key::F2,
            121 => Key::PageDown,
            122 => Key::F1,
            123 => Key::LeftArrow,
            124 => Key::RightArrow,
            125 => Key::DownArrow,
            126 => Key::UpArrow,
            other => Key::Unknown(other as u32),
        }
    }

    fn modifier_pressed(code: u16, flags: u64) -> Option<bool> {
        match code {
            // Left/Right Shift: check device-specific mask, falling back to generic shift bit.
            56 => Some(
                (flags & 0x0002_0002) == 0x0002_0002
                    || (flags & 0x0002_0000 != 0 && flags & 0x0004 == 0),
            ),
            60 => Some(
                (flags & 0x0002_0004) == 0x0002_0004
                    || (flags & 0x0002_0000 != 0 && flags & 0x0002 == 0),
            ),
            // Left/Right Control
            59 => Some(
                (flags & 0x0004_0001) == 0x0004_0001
                    || (flags & 0x0004_0000 != 0 && flags & 0x2000 == 0),
            ),
            62 => Some(
                (flags & 0x0004_2000) == 0x0004_2000
                    || (flags & 0x0004_0000 != 0 && flags & 0x0001 == 0),
            ),
            // Left/Right Option (Alt)
            58 => Some(
                (flags & 0x0008_0020) == 0x0008_0020
                    || (flags & 0x0008_0000 != 0 && flags & 0x0040 == 0),
            ),
            61 => Some(
                (flags & 0x0008_0040) == 0x0008_0040
                    || (flags & 0x0008_0000 != 0 && flags & 0x0020 == 0),
            ),
            // Left/Right Command (Meta)
            55 => Some(
                (flags & 0x0010_0008) == 0x0010_0008
                    || (flags & 0x0010_0000 != 0 && flags & 0x0010 == 0),
            ),
            54 => Some(
                (flags & 0x0010_0010) == 0x0010_0010
                    || (flags & 0x0010_0000 != 0 && flags & 0x0008 == 0),
            ),
            // CapsLock
            57 => Some(flags & 0x0001_0000 != 0),
            _ => None,
        }
    }

    fn other_button(event: CGEventRef) -> Button {
        let num = unsafe { CGEventGetIntegerValueField(event, K_CG_MOUSE_EVENT_BUTTON_NUMBER) };
        match num {
            0 => Button::Left,
            1 => Button::Right,
            2 => Button::Middle,
            n => Button::Unknown(n.saturating_sub(3).clamp(0, 255) as u8),
        }
    }

    unsafe extern "C" fn raw_callback(
        _proxy: CGEventTapProxy,
        ev_type: u32,
        cg_event: CGEventRef,
        user_info: *mut c_void,
    ) -> CGEventRef {
        if user_info.is_null() {
            return cg_event;
        }
        let ctx = &*(user_info as *const TapContext);

        // Automatically re-enable if macOS disabled the tap on timeout.
        if ev_type == K_CG_EVENT_TAP_DISABLED_BY_TIMEOUT
            || ev_type == K_CG_EVENT_TAP_DISABLED_BY_USER_INPUT
        {
            let tap = ctx.tap.load(Ordering::Relaxed);
            if !tap.is_null() {
                CGEventTapEnable(tap, true);
            }
            return cg_event;
        }

        let event_type = match ev_type {
            K_CG_EVENT_LEFT_MOUSE_DOWN => Some(EventType::ButtonPress(Button::Left)),
            K_CG_EVENT_LEFT_MOUSE_UP => Some(EventType::ButtonRelease(Button::Left)),
            K_CG_EVENT_RIGHT_MOUSE_DOWN => Some(EventType::ButtonPress(Button::Right)),
            K_CG_EVENT_RIGHT_MOUSE_UP => Some(EventType::ButtonRelease(Button::Right)),
            K_CG_EVENT_OTHER_MOUSE_DOWN => Some(EventType::ButtonPress(other_button(cg_event))),
            K_CG_EVENT_OTHER_MOUSE_UP => Some(EventType::ButtonRelease(other_button(cg_event))),
            K_CG_EVENT_MOUSE_MOVED
            | K_CG_EVENT_LEFT_MOUSE_DRAGGED
            | K_CG_EVENT_RIGHT_MOUSE_DRAGGED
            | K_CG_EVENT_OTHER_MOUSE_DRAGGED => {
                let p = CGEventGetLocation(cg_event as *const c_void);
                Some(EventType::MouseMove { x: p.x, y: p.y })
            }
            K_CG_EVENT_KEY_DOWN => {
                let code =
                    CGEventGetIntegerValueField(cg_event, K_CG_KEYBOARD_EVENT_KEYCODE) as u16;
                Some(EventType::KeyPress(key_from_code(code)))
            }
            K_CG_EVENT_KEY_UP => {
                let code =
                    CGEventGetIntegerValueField(cg_event, K_CG_KEYBOARD_EVENT_KEYCODE) as u16;
                Some(EventType::KeyRelease(key_from_code(code)))
            }
            K_CG_EVENT_FLAGS_CHANGED => {
                let code =
                    CGEventGetIntegerValueField(cg_event, K_CG_KEYBOARD_EVENT_KEYCODE) as u16;
                let flags = CGEventGetFlags(cg_event);
                let key = key_from_code(code);
                modifier_pressed(code, flags).map(|down| {
                    if down {
                        EventType::KeyPress(key)
                    } else {
                        EventType::KeyRelease(key)
                    }
                })
            }
            K_CG_EVENT_SCROLL_WHEEL => {
                let delta_y = CGEventGetIntegerValueField(cg_event, K_CG_SCROLL_WHEEL_DELTA_AXIS_1);
                let delta_x = CGEventGetIntegerValueField(cg_event, K_CG_SCROLL_WHEEL_DELTA_AXIS_2);
                Some(EventType::Wheel { delta_x, delta_y })
            }
            _ => None,
        };

        // Raw HID delta, valid even while the cursor is decoupled/frozen. Only
        // movement events carry it; the absolute event location is frozen in
        // that mode and must not be used to derive motion.
        let delta = matches!(
            ev_type,
            K_CG_EVENT_MOUSE_MOVED
                | K_CG_EVENT_LEFT_MOUSE_DRAGGED
                | K_CG_EVENT_RIGHT_MOUSE_DRAGGED
                | K_CG_EVENT_OTHER_MOUSE_DRAGGED
        )
        .then(|| {
            (
                CGEventGetDoubleValueField(cg_event, K_CG_MOUSE_EVENT_DELTA_X),
                CGEventGetDoubleValueField(cg_event, K_CG_MOUSE_EVENT_DELTA_Y),
            )
        });

        if let Some(et) = event_type {
            let ev = Event {
                time: SystemTime::UNIX_EPOCH,
                name: None,
                event_type: et,
            };
            if (ctx.callback)(ev, delta).is_none() {
                return std::ptr::null_mut();
            }
        }
        cg_event
    }

    pub fn grab<F>(callback: F) -> anyhow::Result<()>
    where
        F: Fn(Event, Option<(f64, f64)>) -> Option<Event> + 'static,
    {
        let ctx = Box::new(TapContext {
            callback: Box::new(callback),
            tap: AtomicPtr::new(std::ptr::null_mut()),
        });
        let ctx_ptr = Box::into_raw(ctx);

        unsafe {
            let tap = CGEventTapCreate(
                0, // kCGHIDEventTap
                0, // kCGHeadInsertEventTap
                0, // kCGEventTapOptionDefault
                EVENT_MASK,
                raw_callback,
                ctx_ptr as *mut c_void,
            );
            if tap.is_null() {
                drop(Box::from_raw(ctx_ptr));
                anyhow::bail!(
                    "input capture failed: EventTapError (grant Accessibility + Input Monitoring)"
                );
            }
            (*ctx_ptr).tap.store(tap, Ordering::Relaxed);
            let source = CFMachPortCreateRunLoopSource(std::ptr::null(), tap, 0);
            if source.is_null() {
                drop(Box::from_raw(ctx_ptr));
                anyhow::bail!("input capture failed: LoopSourceError");
            }
            let rl = CFRunLoopGetCurrent();
            CFRunLoopAddSource(rl, source, kCFRunLoopCommonModes);
            CGEventTapEnable(tap, true);
            CFRunLoopRun();
        }
        Ok(())
    }
}

/// Ensure the local OS cursor is visible (used when reclaiming control from
/// outside the capture callback, e.g. on disconnect or UDP dead-man timeout).
pub fn ensure_cursor_visible() {
    #[cfg(target_os = "macos")]
    mac_cursor::show_cursor();
}

/// Message sent from the capture thread to the event-driven UDP sender thread.
pub enum CaptureMsg {
    /// A captured input event to forward to the peer.
    Event(InputEvent),
    /// Control state changed (edge crossing, hotkey toggle, panic escape) —
    /// wake the sender thread immediately without waiting for a timeout.
    StateChanged,
}

/// Active peer session currently attached to the process-wide capture thread.
pub struct CaptureSession {
    pub tx: Sender<CaptureMsg>,
    pub control: Arc<Control>,
    pub arrangement: Arc<Mutex<(EdgeConfig, i32)>>,
    /// Main display size (used for macOS warp-to-centre parking so the hidden
    /// cursor always stays on a real physical display, even on L-shaped
    /// multi-monitor setups).
    pub main_screen: (u32, u32),
    /// Full virtual-desktop bounds covering all local physical displays.
    pub bounds: DesktopBounds,
    pub peer_screen: Arc<Mutex<(u32, u32)>>,
}

static ACTIVE_SESSION: OnceLock<Mutex<Option<Arc<CaptureSession>>>> = OnceLock::new();
static CAPTURE_STARTED: AtomicBool = AtomicBool::new(false);

fn session_slot() -> &'static Mutex<Option<Arc<CaptureSession>>> {
    ACTIVE_SESSION.get_or_init(|| Mutex::new(None))
}

fn active_session() -> Option<Arc<CaptureSession>> {
    session_slot().lock().unwrap().clone()
}

/// RAII handle keeping a [`CaptureSession`] attached to the singleton global
/// input grab. Dropping the guard detaches the session, resets `Control` to
/// disconnected/local, and restores cursor visibility on macOS.
pub struct CaptureGuard {
    session: Arc<CaptureSession>,
}

impl Drop for CaptureGuard {
    fn drop(&mut self) {
        self.session.control.set_connected(false);
        let mut slot = session_slot().lock().unwrap();
        if slot
            .as_ref()
            .is_some_and(|cur| Arc::ptr_eq(cur, &self.session))
        {
            *slot = None;
        }
        drop(slot);
        #[cfg(target_os = "macos")]
        mac_cursor::show_cursor();
    }
}

/// Attach `session` to the process-wide `rdev::grab` thread, spawning that
/// thread at most once per process.
///
/// Running a single global grab avoids competing OS event taps (which used to
/// happen when `pair()` ran both `serve()` and `connect()`, or across reconnect
/// retries) and ensures local input is never swallowed when no peer is active.
pub fn attach(session: CaptureSession) -> CaptureGuard {
    let session = Arc::new(session);
    *session_slot().lock().unwrap() = Some(session.clone());

    if CAPTURE_STARTED
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
    {
        std::thread::spawn(|| {
            if let Err(e) = run_singleton() {
                tracing::error!(error = %e, "capture thread stopped");
                // Never leave the cursor hidden/frozen if the tap dies.
                #[cfg(target_os = "macos")]
                mac_cursor::show_cursor();
                CAPTURE_STARTED.store(false, Ordering::SeqCst);
            }
        });
    }

    CaptureGuard { session }
}

/// Start the single process-wide `rdev::grab` loop. Blocks until it errors.
fn run_singleton() -> anyhow::Result<()> {
    // grab's callback is `Fn` (not `FnMut`) and always runs on this single
    // thread, so `Cell` gives zero-lock mutable state on the mouse hot path.
    // (macOS reads raw HID deltas instead of diffing absolute positions.)
    #[cfg(not(target_os = "macos"))]
    let last_pos: std::cell::Cell<Option<(f64, f64)>> = std::cell::Cell::new(None);
    #[cfg(target_os = "macos")]
    let was_active = AtomicBool::new(false);
    // Sub-point remainder carried between mouse events while the cursor is
    // frozen, so slow motion isn't lost to integer rounding.
    #[cfg(target_os = "macos")]
    let delta_frac: std::cell::Cell<(f64, f64)> = std::cell::Cell::new((0.0, 0.0));
    #[cfg(target_os = "macos")]
    {
        mac_cursor::zero_suppression();
        // If a previous run died while the cursor was decoupled, the mouse
        // could still be frozen system-wide. Always restore the association.
        mac_cursor::ensure_associated();
    }
    // Reliable escape hotkeys:
    //  1. BOTH Shift keys held together toggles control.
    //  2. Triple-tap Escape within 800ms unconditionally reclaims local control
    //     ("panic escape" — everyone instinctively mashes Esc if stuck).
    let lshift = AtomicBool::new(false);
    let rshift = AtomicBool::new(false);
    let combo_done = AtomicBool::new(false);
    let esc_taps: Mutex<Vec<std::time::Instant>> = Mutex::new(Vec::new());

    let toggle = move |control: &Control, tx: &Sender<CaptureMsg>| {
        if control.my_away.load(Ordering::Relaxed) {
            // Reclaim my pointer (the pump tells the peer with PointerEnd None).
            control.my_away.store(false, Ordering::Relaxed);
            control.arm_cooldown(EDGE_COOLDOWN);
            *control.return_to.lock().unwrap() = None;
            let _ = tx.send(CaptureMsg::StateChanged);
            tracing::info!("pointer reclaimed (hotkey)");
        } else if control.peer_away.load(Ordering::Relaxed) {
            // Send the visiting pointer home (centre-ish).
            control.peer_away.store(false, Ordering::Relaxed);
            control.arm_cooldown(EDGE_COOLDOWN);
            *control.send_peer_home.lock().unwrap() = Some(i32::MAX); // MAX = centre
            let _ = tx.send(CaptureMsg::StateChanged);
            tracing::info!("visiting pointer sent home (hotkey)");
        } else if control.is_connected() {
            // Push my pointer to the peer (no edge → enter at their centre).
            *control.entry.lock().unwrap() = None;
            control.my_away.store(true, Ordering::Relaxed);
            let _ = tx.send(CaptureMsg::StateChanged);
            tracing::info!("pointer pushed to peer (hotkey)");
        } else {
            tracing::debug!("ignoring toggle hotkey while no peer is connected");
        }
    };

    let callback = move |event: Event, raw_delta: Option<(f64, f64)>| -> Option<Event> {
        #[cfg(not(target_os = "macos"))]
        let _ = raw_delta;
        let Some(session) = active_session() else {
            #[cfg(target_os = "macos")]
            if was_active.swap(false, Ordering::Relaxed) {
                mac_cursor::show_cursor();
                delta_frac.set((0.0, 0.0));
            }
            return Some(event);
        };

        let control = &session.control;
        let connected = control.is_connected();
        if !connected {
            control.my_away.store(false, Ordering::Relaxed);
            #[cfg(target_os = "macos")]
            if was_active.swap(false, Ordering::Relaxed) {
                mac_cursor::show_cursor();
                delta_frac.set((0.0, 0.0));
            }
            return Some(event);
        }

        let main_screen = session.main_screen;
        let bounds = session.bounds;
        #[cfg(target_os = "macos")]
        let (cx, cy) = (main_screen.0 as f64 / 2.0, main_screen.1 as f64 / 2.0);
        #[cfg(not(target_os = "macos"))]
        let _ = main_screen;

        // --- Reliable both-Shift escape combo (does not swallow the keys, so
        //     capitals still work when typing on the remote). ---
        match event.event_type {
            EventType::KeyPress(rdev::Key::ShiftLeft) => lshift.store(true, Ordering::Relaxed),
            EventType::KeyRelease(rdev::Key::ShiftLeft) => {
                lshift.store(false, Ordering::Relaxed);
                combo_done.store(false, Ordering::Relaxed);
            }
            EventType::KeyPress(rdev::Key::ShiftRight) => rshift.store(true, Ordering::Relaxed),
            EventType::KeyRelease(rdev::Key::ShiftRight) => {
                rshift.store(false, Ordering::Relaxed);
                combo_done.store(false, Ordering::Relaxed);
            }
            _ => {}
        }
        if lshift.load(Ordering::Relaxed)
            && rshift.load(Ordering::Relaxed)
            && !combo_done.swap(true, Ordering::Relaxed)
        {
            toggle(control, &session.tx);
        }

        // Triple-tap Escape within 800ms unconditionally reclaims local control.
        if let EventType::KeyPress(rdev::Key::Escape) = event.event_type {
            let now = std::time::Instant::now();
            let mut taps = esc_taps.lock().unwrap();
            taps.retain(|t| now.duration_since(*t) <= std::time::Duration::from_millis(800));
            taps.push(now);
            if taps.len() >= 3 && control.my_away.swap(false, Ordering::Relaxed) {
                taps.clear();
                control.arm_cooldown(EDGE_COOLDOWN);
                *control.return_to.lock().unwrap() = None;
                let _ = session.tx.send(CaptureMsg::StateChanged);
                ensure_cursor_visible();
                tracing::warn!("pointer force-reclaimed (triple Escape)");
                return Some(event);
            }
        }

        // F12 also toggles (works well on Windows where it's a real F-key).
        if let EventType::KeyPress(k) = event.event_type {
            if k == TOGGLE_KEY {
                toggle(control, &session.tx);
                return None;
            }
        }

        // SYMMETRIC edge logic. The real cursor on this screen may be driven by
        // local hands OR by the peer's injected input; either way, when it hits
        // the shared border inside the overlap:
        //  * a VISITING pointer (peer_away) crosses back home;
        //  * otherwise MY pointer goes away to the peer.
        if !control.my_away.load(Ordering::Relaxed) {
            if let EventType::MouseMove { x, y } = event.event_type {
                let (xi, yi) = (x.round() as i32, y.round() as i32);
                // Arm the visitor's return only after it moved IN from the entry
                // edge — otherwise it would bounce straight back (border jitter).
                if control.peer_away.load(Ordering::Relaxed)
                    && !control.host_armed.load(Ordering::Relaxed)
                {
                    if let Some((e, _)) = *control.host_span.lock().unwrap() {
                        const ARM: i32 = 60;
                        let armed = match e {
                            Edge::Left => xi > bounds.min_x + ARM,
                            Edge::Right => xi < bounds.min_x + bounds.width as i32 - 1 - ARM,
                            Edge::Top => yi > bounds.min_y + ARM,
                            Edge::Bottom => yi < bounds.min_y + bounds.height as i32 - 1 - ARM,
                        };
                        if armed {
                            control.host_armed.store(true, Ordering::Relaxed);
                        }
                    }
                }
                // Arrangement is LIVE: it may arrive/change via the peer's Hello.
                let (edges, offset) = *session.arrangement.lock().unwrap();
                if let Some(edge) = edges.hit(xi, yi) {
                    // 0-based position along the edge within this desktop's bounds.
                    let perp = edges.perp_for(edge, xi, yi);
                    if control.peer_away.load(Ordering::Relaxed) {
                        // The visitor leaves through the edge it entered, within
                        // the span its PointerEnter allowed — and only once armed.
                        let ok = control.host_armed.load(Ordering::Relaxed)
                            && control.host_span.lock().unwrap().is_some_and(|(e, span)| {
                                e == edge && crate::edge::in_span(perp, span)
                            });
                        if ok {
                            control.peer_away.store(false, Ordering::Relaxed);
                            control.arm_cooldown(EDGE_COOLDOWN);
                            *control.send_peer_home.lock().unwrap() = Some(perp);
                            let _ = session.tx.send(CaptureMsg::StateChanged);
                            tracing::info!(?edge, perp, "visiting pointer crossed home");
                        }
                    } else if !control.in_cooldown() {
                        // My pointer leaves — only where the two screens genuinely
                        // overlap. `crossing_allowed` also rejects stale/partial
                        // layout data (zero screen sizes, degenerate overlap
                        // spans) so the cursor can never get stuck "away" on an
                        // arrangement that doesn't exist.
                        let peer = *session.peer_screen.lock().unwrap();
                        if crate::edge::crossing_allowed(bounds.size(), peer, edge, perp, offset) {
                            *control.entry.lock().unwrap() = Some((edge, perp));
                            control.my_away.store(true, Ordering::Relaxed);
                            let _ = session.tx.send(CaptureMsg::StateChanged);
                            tracing::info!(?edge, perp, "my pointer crossed to the peer");
                        }
                    }
                }
            }
        }

        let is_active = control.is_connected() && control.my_away.load(Ordering::Relaxed);

        // macOS: on control changes, hide/show the local cursor. While away it
        // is parked at the centre and decoupled from the mouse, so it stays put
        // (no hover highlights, no wandering onto another display).
        #[cfg(target_os = "macos")]
        {
            let was = was_active.swap(is_active, Ordering::Relaxed);
            if is_active && !was {
                delta_frac.set((0.0, 0.0));
                mac_cursor::hide_cursor_at(cx, cy);
            } else if !is_active && was {
                delta_frac.set((0.0, 0.0));
                // Re-place our cursor where the client crossed back, so it
                // returns at the matching spot (not the centre), then reconnect
                // it to the mouse.
                let (wx, wy) = match control.return_to.lock().unwrap().take() {
                    Some((edge, perp)) => {
                        let (px, py) = crate::edge::entry_point_in(bounds, edge, perp);
                        (px as f64, py as f64)
                    }
                    None => (cx, cy),
                };
                mac_cursor::restore_at(wx, wy);
            }
        }

        let mapped = match event.event_type {
            EventType::MouseMove { x, y } => {
                // macOS uses the raw HID delta; the event location is frozen
                // while the cursor is decoupled.
                #[cfg(target_os = "macos")]
                let _ = (x, y);
                #[cfg(target_os = "macos")]
                let ev = {
                    if is_active {
                        // The local cursor is parked, hidden and decoupled from
                        // the mouse, so the event's location never changes. The
                        // raw HID delta carried by the event is the real motion.
                        match raw_delta {
                            Some((dx, dy)) => {
                                // Carry the sub-point remainder between events so
                                // slow trackpad motion isn't lost to rounding.
                                if !dx.is_finite() || !dy.is_finite() {
                                    delta_frac.set((0.0, 0.0));
                                    None
                                } else {
                                    let (mut fx, mut fy) = delta_frac.get();
                                    fx += dx;
                                    fy += dy;
                                    let ix = fx.round() as i32;
                                    let iy = fy.round() as i32;
                                    let spike = (ix as f64).abs() > cx - 10.0
                                        || (iy as f64).abs() > cy - 10.0;
                                    if spike {
                                        // Absurd jump from a stalled tap: drop it.
                                        delta_frac.set((0.0, 0.0));
                                        None
                                    } else if ix != 0 || iy != 0 {
                                        delta_frac.set((fx - ix as f64, fy - iy as f64));
                                        Some(InputEvent::MouseMove { dx: ix, dy: iy })
                                    } else {
                                        delta_frac.set((fx, fy));
                                        None
                                    }
                                }
                            }
                            None => None,
                        }
                    } else {
                        // Local pointer: nothing to forward.
                        None
                    }
                };
                #[cfg(not(target_os = "macos"))]
                let ev = {
                    let prev = last_pos.replace(Some((x, y)));
                    prev.map(|(px, py)| InputEvent::MouseMove {
                        dx: (x - px).round() as i32,
                        dy: (y - py).round() as i32,
                    })
                };
                ev
            }
            EventType::ButtonPress(b) => Some(InputEvent::MouseButton {
                button: to_button(b),
                pressed: true,
            }),
            EventType::ButtonRelease(b) => Some(InputEvent::MouseButton {
                button: to_button(b),
                pressed: false,
            }),
            EventType::Wheel { delta_x, delta_y } => Some(InputEvent::Scroll {
                dx: delta_x as f32,
                dy: delta_y as f32,
            }),
            EventType::KeyPress(k) => Some(InputEvent::Key {
                key: keymap::from_rdev(k),
                pressed: true,
            }),
            EventType::KeyRelease(k) => Some(InputEvent::Key {
                key: keymap::from_rdev(k),
                pressed: false,
            }),
        };

        if is_active {
            if let Some(ev) = mapped {
                let _ = session.tx.send(CaptureMsg::Event(ev));
            }
            // While our pointer is away the local cursor is parked, hidden and
            // decoupled from the mouse, so NOTHING — including mouse-move — may
            // reach the window server. Letting moves through would move the
            // hidden cursor over local UI and trigger hover highlights.
            None
        } else {
            Some(event) // let this machine handle it normally
        }
    };

    #[cfg(target_os = "macos")]
    {
        mac_grab::grab(callback)?;
    }
    #[cfg(not(target_os = "macos"))]
    {
        rdev::grab(move |e| callback(e, None))
            .map_err(|e| anyhow::anyhow!("input capture failed: {e:?}"))?;
    }
    Ok(())
}

fn to_button(b: rdev::Button) -> MouseButton {
    match b {
        rdev::Button::Left => MouseButton::Left,
        rdev::Button::Right => MouseButton::Right,
        rdev::Button::Middle => MouseButton::Middle,
        rdev::Button::Unknown(n) => MouseButton::Other(n),
    }
}
