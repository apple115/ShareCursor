//! Shared control state between the capture thread and the network pump.
//!
//! SYMMETRIC (ShareMouse-style) model: both machines always capture their own
//! input AND inject the peer's. Exactly one pointer is "away" at a time:
//!
//!  * `my_away`   — MY pointer crossed onto the peer's screen: my physical
//!    input is suppressed locally and forwarded; my cursor is hidden/parked.
//!  * `peer_away` — the PEER's pointer is on MY screen: their forwarded input
//!    is injected here and drives my real cursor. My own physical input still
//!    works locally (local-first, inputs merge like ShareMouse).
//!
//! Capture flips these on edge hits / hotkeys; the network pump diff-detects
//! and sends the matching `PointerEnter` / `PointerEnd` messages.

use std::sync::atomic::AtomicBool;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use sharecursor_protocol::Edge;

/// Brief cooldown after a pointer returns home or a visitor leaves, preventing
/// immediate border jitter / ping-pong bounce-backs (1-2 ms double crossings).
pub const EDGE_COOLDOWN: Duration = Duration::from_millis(300);

/// Shared, thread-safe control state.
pub struct Control {
    /// True only while a peer session is actively connected. When false, local
    /// input must never be swallowed or handed off to a peer.
    pub connected: AtomicBool,
    /// My pointer is on the peer's screen (forward my input, hide my cursor).
    pub my_away: AtomicBool,
    /// The peer's pointer is on my screen (their input is injected here).
    pub peer_away: AtomicBool,
    /// How my pointer last went away:
    ///  * `Some((edge, perp))` — crossed a screen edge at that perpendicular px.
    ///  * `None` — manual hotkey toggle (enter at the peer's centre).
    pub entry: Mutex<Option<(Edge, i32)>>,
    /// Where my cursor re-appears when my pointer comes home: border edge +
    /// perpendicular pixel. `None` = stay where it is / centre.
    pub return_to: Mutex<Option<(Edge, i32)>>,
    /// Set by capture when the VISITING pointer (peer's) crossed back home at
    /// this my-local perpendicular pixel; the pump maps + sends `PointerEnd`.
    pub send_peer_home: Mutex<Option<i32>>,
    /// While `peer_away`: the edge the visitor entered through + the span along
    /// it where crossing back is allowed (from its `PointerEnter`).
    pub host_span: Mutex<Option<(Edge, (i32, i32))>>,
    /// While `peer_away`: the visitor must move some distance IN from the entry
    /// edge before a return-crossing is allowed — otherwise it bounces straight
    /// back out (jitter/ping-pong at the border).
    pub host_armed: AtomicBool,
    /// Set by the UDP receiver thread when a remote `PointerEnter`/`PointerEnd`
    /// cleared `my_away`, so the sender thread syncs `prev_my_away = false`
    /// without echoing a redundant `PointerEnd` back to the peer.
    pub remote_reclaimed: AtomicBool,
    /// Do not start a new outgoing edge hand-off until this instant has passed.
    cooldown_until: Mutex<Option<Instant>>,
}

impl Control {
    pub fn new() -> Self {
        Self {
            connected: AtomicBool::new(false),
            my_away: AtomicBool::new(false),
            peer_away: AtomicBool::new(false),
            entry: Mutex::new(None),
            return_to: Mutex::new(None),
            send_peer_home: Mutex::new(None),
            host_span: Mutex::new(None),
            host_armed: AtomicBool::new(false),
            remote_reclaimed: AtomicBool::new(false),
            cooldown_until: Mutex::new(None),
        }
    }

    /// Arm the edge-crossing cooldown for `dur`.
    pub fn arm_cooldown(&self, dur: Duration) {
        *self.cooldown_until.lock().unwrap() = Some(Instant::now() + dur);
    }

    /// True while inside the post-crossing cooldown window.
    pub fn in_cooldown(&self) -> bool {
        self.cooldown_until
            .lock()
            .unwrap()
            .is_some_and(|until| Instant::now() < until)
    }

    /// Whether a peer session is currently connected.
    pub fn is_connected(&self) -> bool {
        self.connected.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Update connection state. Transitioning to disconnected immediately
    /// resets all away/handoff state so local input can never stay locked out.
    pub fn set_connected(&self, connected: bool) {
        use std::sync::atomic::Ordering;
        self.connected.store(connected, Ordering::Relaxed);
        if !connected {
            self.my_away.store(false, Ordering::Relaxed);
            self.peer_away.store(false, Ordering::Relaxed);
            self.host_armed.store(false, Ordering::Relaxed);
            self.remote_reclaimed.store(false, Ordering::Relaxed);
            *self.entry.lock().unwrap() = None;
            *self.return_to.lock().unwrap() = None;
            *self.send_peer_home.lock().unwrap() = None;
            *self.host_span.lock().unwrap() = None;
            *self.cooldown_until.lock().unwrap() = None;
        }
    }
}

impl Default for Control {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    #[test]
    fn starts_disconnected_and_local() {
        let c = Control::new();
        assert!(!c.is_connected());
        assert!(!c.my_away.load(Ordering::Relaxed));
        assert!(!c.peer_away.load(Ordering::Relaxed));
    }

    #[test]
    fn disconnect_resets_all_away_state() {
        let c = Control::new();
        c.set_connected(true);
        c.my_away.store(true, Ordering::Relaxed);
        c.peer_away.store(true, Ordering::Relaxed);
        c.host_armed.store(true, Ordering::Relaxed);
        *c.entry.lock().unwrap() = Some((Edge::Right, 100));
        *c.return_to.lock().unwrap() = Some((Edge::Right, 100));
        *c.send_peer_home.lock().unwrap() = Some(200);
        *c.host_span.lock().unwrap() = Some((Edge::Left, (0, 500)));

        c.set_connected(false);

        assert!(!c.is_connected());
        assert!(!c.my_away.load(Ordering::Relaxed));
        assert!(!c.peer_away.load(Ordering::Relaxed));
        assert!(!c.host_armed.load(Ordering::Relaxed));
        assert!(c.entry.lock().unwrap().is_none());
        assert!(c.return_to.lock().unwrap().is_none());
        assert!(c.send_peer_home.lock().unwrap().is_none());
        assert!(c.host_span.lock().unwrap().is_none());
    }
}
