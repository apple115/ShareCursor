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
//! rdev reports **absolute** cursor positions; we convert to relative deltas so
//! the client's cursor tracks motion without coupling to screen geometry.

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
//  * keep warping it to the screen centre so it never hits an edge,
//  * zero the local-events suppression interval so warps don't lag.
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
        fn CGEventCreate(source: *const c_void) -> *const c_void;
        fn CGEventGetLocation(event: *const c_void) -> CGPoint;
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
    /// The ACTUAL current cursor position (not a stale event location). This is
    /// what makes the warp-to-centre delta scheme stable (Deskflow does the same).
    pub fn current_pos() -> (f64, f64) {
        unsafe {
            let e = CGEventCreate(std::ptr::null());
            let p = CGEventGetLocation(e);
            if !e.is_null() {
                CFRelease(e);
            }
            (p.x, p.y)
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

    pub fn hide_cursor() {
        if CURSOR_HIDDEN.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        set_bg_cursor_property();
        unsafe {
            CGDisplayHideCursor(CGMainDisplayID());
            CGAssociateMouseAndMouseCursorPosition(true); // visibility bug fix
        }
    }
    pub fn show_cursor() {
        if !CURSOR_HIDDEN.swap(false, std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        set_bg_cursor_property();
        unsafe {
            CGDisplayShowCursor(CGMainDisplayID());
            CGAssociateMouseAndMouseCursorPosition(true);
        }
    }
}

/// Active peer session currently attached to the process-wide capture thread.
pub struct CaptureSession {
    pub tx: Sender<InputEvent>,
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
                CAPTURE_STARTED.store(false, Ordering::SeqCst);
            }
        });
    }

    CaptureGuard { session }
}

/// Start the single process-wide `rdev::grab` loop. Blocks until it errors.
fn run_singleton() -> anyhow::Result<()> {
    // grab's callback is `Fn` (not `FnMut`) so mutable state lives behind locks.
    let last_pos: Mutex<Option<(f64, f64)>> = Mutex::new(None);
    #[cfg(target_os = "macos")]
    let was_active = AtomicBool::new(false);
    #[cfg(target_os = "macos")]
    let awaiting_warp = AtomicBool::new(false);
    #[cfg(target_os = "macos")]
    mac_cursor::zero_suppression();
    // Reliable escape hotkey: BOTH Shift keys held together toggles control.
    // Works on every keyboard and (unlike F12 on macOS, which is a media key)
    // is captured reliably by rdev. This is the "get me unstuck" combo.
    let lshift = AtomicBool::new(false);
    let rshift = AtomicBool::new(false);
    let combo_done = AtomicBool::new(false);

    let toggle = move |control: &Control| {
        if control.my_away.load(Ordering::Relaxed) {
            // Reclaim my pointer (the pump tells the peer with PointerEnd None).
            control.my_away.store(false, Ordering::Relaxed);
            control.arm_cooldown(EDGE_COOLDOWN);
            *control.return_to.lock().unwrap() = None;
            tracing::info!("pointer reclaimed (hotkey)");
        } else if control.peer_away.load(Ordering::Relaxed) {
            // Send the visiting pointer home (centre-ish).
            control.peer_away.store(false, Ordering::Relaxed);
            control.arm_cooldown(EDGE_COOLDOWN);
            *control.send_peer_home.lock().unwrap() = Some(i32::MAX); // MAX = centre
            tracing::info!("visiting pointer sent home (hotkey)");
        } else if control.is_connected() {
            // Push my pointer to the peer (no edge → enter at their centre).
            *control.entry.lock().unwrap() = None;
            control.my_away.store(true, Ordering::Relaxed);
            tracing::info!("pointer pushed to peer (hotkey)");
        } else {
            tracing::debug!("ignoring toggle hotkey while no peer is connected");
        }
    };

    let callback = move |event: Event| -> Option<Event> {
        let Some(session) = active_session() else {
            #[cfg(target_os = "macos")]
            if was_active.swap(false, Ordering::Relaxed) {
                mac_cursor::show_cursor();
                *last_pos.lock().unwrap() = None;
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
                *last_pos.lock().unwrap() = None;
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
            toggle(control);
        }

        // F12 also toggles (works well on Windows where it's a real F-key).
        if let EventType::KeyPress(k) = event.event_type {
            if k == TOGGLE_KEY {
                toggle(control);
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
                            tracing::info!(?edge, perp, "my pointer crossed to the peer");
                        }
                    }
                }
            }
        }

        let is_active = control.is_connected() && control.my_away.load(Ordering::Relaxed);

        // macOS: on control changes, hide/show the local cursor and recentre it.
        #[cfg(target_os = "macos")]
        {
            let was = was_active.swap(is_active, Ordering::Relaxed);
            if is_active && !was {
                mac_cursor::hide_cursor();
                mac_cursor::warp_to(cx, cy);
                awaiting_warp.store(true, Ordering::Relaxed);
                *last_pos.lock().unwrap() = Some((cx, cy));
            } else if !is_active && was {
                awaiting_warp.store(false, Ordering::Relaxed);
                mac_cursor::show_cursor();
                // Re-place our cursor where the client crossed back, so it
                // returns at the matching spot (not the centre).
                let (wx, wy) = match control.return_to.lock().unwrap().take() {
                    Some((edge, perp)) => {
                        let (px, py) = crate::edge::entry_point_in(bounds, edge, perp);
                        (px as f64, py as f64)
                    }
                    None => (cx, cy),
                };
                mac_cursor::warp_to(wx, wy);
                *last_pos.lock().unwrap() = None;
            }
        }

        let mapped = match event.event_type {
            EventType::MouseMove { x, y } => {
                #[cfg(target_os = "macos")]
                let ev = {
                    let mut lp = last_pos.lock().unwrap();
                    if is_active {
                        let _ = (x, y); // event position is stale; we query live
                        let (mx, my) = mac_cursor::current_pos();
                        // After a warp to centre, ignore any pre-warp stale
                        // readings until the cursor actually lands near centre.
                        if awaiting_warp.load(Ordering::Relaxed) {
                            let near_center = (mx - cx).abs() < 150.0 && (my - cy).abs() < 150.0;
                            if near_center {
                                awaiting_warp.store(false, Ordering::Relaxed);
                                *lp = Some((mx, my));
                            }
                            None
                        } else {
                            let (px, py) = (*lp).unwrap_or((mx, my));
                            let dx = (mx - px).round() as i32;
                            let dy = (my - py).round() as i32;
                            // Only warp back to centre when the hidden cursor
                            // approaches a screen edge — NOT on every single
                            // pixel move. Continuous warping breaks macOS
                            // long-press/drag smoothness and drops sub-pixel
                            // motion.
                            let margin = 100.0_f64.min(cx / 2.0).min(cy / 2.0);
                            let near_edge = mx < margin
                                || mx > (main_screen.0 as f64 - margin)
                                || my < margin
                                || my > (main_screen.1 as f64 - margin);
                            if near_edge {
                                mac_cursor::warp_to(cx, cy);
                                awaiting_warp.store(true, Ordering::Relaxed);
                                *lp = Some((cx, cy));
                            } else if dx != 0 || dy != 0 {
                                // Advance by the exact integer delta emitted so
                                // sub-pixel motion accumulates cleanly.
                                *lp = Some((px + dx as f64, py + dy as f64));
                            }
                            if (dx == 0 && dy == 0)
                                || (dx.abs() as f64) > cx - 10.0
                                || (dy.abs() as f64) > cy - 10.0
                            {
                                None
                            } else {
                                Some(InputEvent::MouseMove { dx, dy })
                            }
                        }
                    } else {
                        let e = (*lp).map(|(px, py)| InputEvent::MouseMove {
                            dx: (x - px).round() as i32,
                            dy: (y - py).round() as i32,
                        });
                        *lp = Some((x, y));
                        e
                    }
                };
                #[cfg(not(target_os = "macos"))]
                let ev = {
                    let mut lp = last_pos.lock().unwrap();
                    let e = (*lp).map(|(px, py)| InputEvent::MouseMove {
                        dx: (x - px).round() as i32,
                        dy: (y - py).round() as i32,
                    });
                    *lp = Some((x, y));
                    e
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
                let _ = session.tx.send(ev);
            }
            // macOS: mouse-move MUST pass through so the re-centre warp is
            // honoured by the window server (Deskflow does the same); everything
            // else (clicks, keys, scroll) is suppressed locally. On other
            // platforms rdev suppresses cleanly, so we drop everything.
            #[cfg(target_os = "macos")]
            {
                if matches!(event.event_type, EventType::MouseMove { .. }) {
                    Some(event)
                } else {
                    None
                }
            }
            #[cfg(not(target_os = "macos"))]
            {
                None
            }
        } else {
            Some(event) // let this machine handle it normally
        }
    };

    rdev::grab(callback).map_err(|e| anyhow::anyhow!("input capture failed: {e:?}"))?;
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
