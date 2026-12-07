//! Server (`serve`) and client (`connect`) run loops wiring capture + transport
//! + injection + encryption together. Native-only (needs input capture).
//!
//! Session bring-up:
//!  1. A TCP handshake (X25519 + PSK) authenticates the peers and derives two
//!     encrypted sessions — one for the UDP input channel, one for the TCP bulk
//!     channel (clipboard + files).
//!  2. The input session keys the UDP channel; the bulk session keys the TCP
//!     connection. From then on every byte on the wire is authenticated
//!     ChaCha20-Poly1305.

use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use sharecursor_protocol::crypto::{Role, Session};
use sharecursor_protocol::{BulkMsg, Edge, InputEvent, InputMsg};

/// A batch that releases every modifier key on the client. Sent on every
/// control hand-off so a modifier held during the switch can't stay stuck down
/// on the other machine (the classic "Alt+Tab / Ctrl stuck" bug).
fn release_all_modifiers() -> InputMsg {
    use sharecursor_protocol::Key::{LAlt, LCtrl, LMeta, LShift, RAlt, RCtrl, RMeta, RShift};
    InputMsg::Events(vec![
        InputEvent::Key {
            key: LCtrl,
            pressed: false,
        },
        InputEvent::Key {
            key: RCtrl,
            pressed: false,
        },
        InputEvent::Key {
            key: LAlt,
            pressed: false,
        },
        InputEvent::Key {
            key: RAlt,
            pressed: false,
        },
        InputEvent::Key {
            key: LShift,
            pressed: false,
        },
        InputEvent::Key {
            key: RShift,
            pressed: false,
        },
        InputEvent::Key {
            key: LMeta,
            pressed: false,
        },
        InputEvent::Key {
            key: RMeta,
            pressed: false,
        },
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crossing_maps_to_opposite_edge() {
        assert_eq!(opposite(Edge::Right), Edge::Left);
        assert_eq!(opposite(Edge::Left), Edge::Right);
        assert_eq!(opposite(Edge::Top), Edge::Bottom);
        assert_eq!(opposite(Edge::Bottom), Edge::Top);
        // Leave the server's RIGHT edge at y=432 → enter the client's LEFT edge
        // at y=432 on a 2560×1440 screen.
        assert_eq!(
            crate::edge::entry_point(opposite(Edge::Right), 432, 2560, 1440),
            (8, 432)
        );
        // Leave BOTTOM at x=1440 → enter TOP at x=1440 on a 1920×1080 screen.
        assert_eq!(
            crate::edge::entry_point(opposite(Edge::Bottom), 1440, 1920, 1080),
            (1440, 8)
        );
    }

    #[test]
    fn coalesces_adjacent_mouse_moves_preserving_event_order() {
        let mut batch = Vec::new();
        coalesce_moves(&mut batch, InputEvent::MouseMove { dx: 3, dy: -2 });
        coalesce_moves(&mut batch, InputEvent::MouseMove { dx: 5, dy: 4 });
        coalesce_moves(
            &mut batch,
            InputEvent::MouseButton {
                button: sharecursor_protocol::MouseButton::Left,
                pressed: true,
            },
        );
        coalesce_moves(&mut batch, InputEvent::MouseMove { dx: -1, dy: 2 });
        coalesce_moves(&mut batch, InputEvent::MouseMove { dx: -4, dy: 1 });
        assert_eq!(
            batch,
            vec![
                InputEvent::MouseMove { dx: 8, dy: 2 },
                InputEvent::MouseButton {
                    button: sharecursor_protocol::MouseButton::Left,
                    pressed: true,
                },
                InputEvent::MouseMove { dx: -5, dy: 3 },
            ]
        );
    }
}

/// The client enters from the edge opposite the one the server's cursor left by
/// (leave the Mac's right edge → arrive at the PC's left edge).
fn opposite(e: Edge) -> Edge {
    match e {
        Edge::Left => Edge::Right,
        Edge::Right => Edge::Left,
        Edge::Top => Edge::Bottom,
        Edge::Bottom => Edge::Top,
    }
}

use crate::bulk::BulkConn;
use crate::capture;
use crate::clipboard;
use crate::config::Config;
use crate::control::{Control, EDGE_COOLDOWN};
use crate::discovery;
use crate::edge::{
    client_return_span, entry_point_in, map_to_client, perp_dim, DesktopBounds, EdgeConfig,
};
use crate::filexfer::FileReceiver;
use crate::status;
use crate::transport::InputChannel;

/// Everything one symmetric peer session shares between the capture thread,
/// the bulk (Hello/clipboard) thread and the input pump. Both machines build
/// exactly the same thing — there is no server/client asymmetry at runtime.
#[derive(Clone)]
struct Shared {
    control: Arc<Control>,
    /// (edge config, arrangement offset) — LIVE: the peer's Hello can install
    /// or update it (configure the layout once, on either machine).
    arrangement: Arc<Mutex<(EdgeConfig, i32)>>,
    /// My bordered edge (where the peer's screen sits). LIVE, like above.
    border: Arc<Mutex<Option<Edge>>>,
    /// The peer's screen size (LIVE, learned from its Hello).
    peer_screen: Arc<Mutex<(u32, u32)>>,
    /// The peer's display name (learned from Hello).
    peer_name: Arc<Mutex<Option<String>>>,
    /// The peer's IP address (for status UI).
    peer_ip: Arc<Mutex<Option<String>>>,
    /// Full virtual-desktop bounds covering all local physical displays.
    bounds: DesktopBounds,
    /// Main display size (used for macOS cursor parking).
    main_screen: (u32, u32),
    /// Outgoing bulk-channel sender (set once the bulk thread is up) — lets the
    /// pump push a refreshed Hello when the user re-arranges mid-session.
    hello_tx: Arc<Mutex<Option<mpsc::SyncSender<BulkMsg>>>>,
    /// Last observed/written `config.toml` mtime so our own `record_peer_*`
    /// writes never trigger a feedback loop of `reload_arrangement` → `Hello`.
    cfg_mtime: Arc<Mutex<Option<SystemTime>>>,
}

fn current_cfg_mtime() -> Option<SystemTime> {
    std::fs::metadata(Config::default_path())
        .and_then(|m| m.modified())
        .ok()
}

/// Build the shared state from the local config (arrangement may be absent —
/// the peer's Hello can supply it later).
fn build_shared(cfg: &Config) -> Shared {
    let displays = crate::emit::all_displays();
    let bounds = DesktopBounds::from_displays(&displays);
    let main_screen = displays
        .iter()
        .find(|d| d.is_main)
        .map(|d| (d.width, d.height))
        .unwrap_or_else(|| bounds.size());
    tracing::info!(
        displays = displays.len(),
        min_x = bounds.min_x,
        min_y = bounds.min_y,
        width = bounds.width,
        height = bounds.height,
        "desktop bounds (auto-detected)"
    );
    let border = cfg.machine(&cfg.name).and_then(|m| {
        if m.right.is_some() {
            Some(Edge::Right)
        } else if m.left.is_some() {
            Some(Edge::Left)
        } else if m.top.is_some() {
            Some(Edge::Top)
        } else if m.bottom.is_some() {
            Some(Edge::Bottom)
        } else {
            None
        }
    });
    let edges = match (cfg.machine(&cfg.name), cfg.auto_edge_switch) {
        (Some(m), true) => EdgeConfig::with_origin(
            bounds.min_x,
            bounds.min_y,
            bounds.width,
            bounds.height,
            m.left.is_some(),
            m.right.is_some(),
            m.top.is_some(),
            m.bottom.is_some(),
        ),
        _ => EdgeConfig::none(),
    };
    let peer_screen = cfg
        .machines
        .iter()
        .find(|m| m.name != cfg.name)
        .and_then(|m| m.screen)
        .unwrap_or((0, 0));
    Shared {
        control: Arc::new(Control::new()),
        arrangement: Arc::new(Mutex::new((edges, cfg.offset))),
        border: Arc::new(Mutex::new(border)),
        peer_screen: Arc::new(Mutex::new(peer_screen)),
        peer_name: Arc::new(Mutex::new(None)),
        peer_ip: Arc::new(Mutex::new(None)),
        bounds,
        main_screen,
        hello_tx: Arc::new(Mutex::new(None)),
        cfg_mtime: Arc::new(Mutex::new(current_cfg_mtime())),
    }
}

/// My own Hello: name + desktop bounds size + my arrangement (so a peer with
/// none adopts it). `refresh` = the user just re-arranged; the peer must adopt
/// unconditionally.
fn my_hello(cfg_name: &str, sh: &Shared, refresh: bool) -> BulkMsg {
    BulkMsg::Hello {
        version: sharecursor_protocol::PROTOCOL_VERSION,
        name: cfg_name.to_string(),
        screen: sh.bounds.size(),
        edge: *sh.border.lock().unwrap(),
        offset: sh.arrangement.lock().unwrap().1,
        refresh,
    }
}

/// Reload the arrangement from the config (the settings window saved while we
/// were running) into the live shared state, and tell the peer so it adopts.
/// This is what makes "connect first, arrange after" work without restarts.
fn reload_arrangement(cfg_name: &str, sh: &Shared) {
    let Ok(cfg) = Config::load(&Config::default_path()) else {
        return;
    };
    let fresh = build_shared(&cfg);
    *sh.border.lock().unwrap() = *fresh.border.lock().unwrap();
    *sh.arrangement.lock().unwrap() = *fresh.arrangement.lock().unwrap();
    if let Some(tx) = sh.hello_tx.lock().unwrap().as_ref() {
        let _ = tx.send(my_hello(cfg_name, sh, true));
    }
    tracing::info!("arrangement reloaded from settings and sent to the peer");
}

/// Load the config or explain how to create one.
fn load_config() -> anyhow::Result<Config> {
    let path = Config::default_path();
    if !path.exists() {
        anyhow::bail!(
            "no config at {} — run `sharecursor init-config` and edit the PSK + layout first",
            path.display()
        );
    }
    Config::load(&path)
}

fn resolve(addr: &str) -> anyhow::Result<SocketAddr> {
    addr.to_socket_addrs()?
        .next()
        .ok_or_else(|| anyhow::anyhow!("could not resolve address {addr}"))
}

/// Zero-config auto-pairing: advertise ourselves and search for a peer on the
/// LAN, then connect automatically — no IP, no manual matching. If both sides
/// have an explicit `role`, that decides who serves; otherwise a deterministic
/// name tiebreaker makes exactly one side the server. The client retries until
/// the server is up, so start order doesn't matter.
#[cfg(feature = "native")]
pub fn pair() -> anyhow::Result<()> {
    let cfg = load_config()?;
    let me = cfg.name.clone();
    let port = cfg.port;

    // Listen + advertise IMMEDIATELY (serve does both) — so even if WE can't
    // see the peer (its mDNS blocked by a firewall), the peer can still find
    // and dial US. Browsing below only decides whether WE should dial.
    {
        let bind = format!("0.0.0.0:{port}");
        std::thread::spawn(move || {
            if let Err(e) = serve(&bind) {
                tracing::warn!(error = %e, "listener stopped");
            }
        });
    }
    tracing::info!(name = %me, "auto-pairing: listening, advertising and searching…");
    status::publish_pairing("Searching for peer on LAN…");

    let my_id = Config::ensure_device_id(&Config::default_path());
    loop {
        let peers = discovery::list(Duration::from_secs(2)).unwrap_or_default();
        // Identity = stable device id (never the name; names can collide or be
        // renamed to "mac (2)" by mDNS). Skip ourselves by id.
        if let Some((fullname, addr, pid)) = peers
            .into_iter()
            .find(|(_, _, pid)| !pid.is_empty() && *pid != my_id)
        {
            let peer = fullname.split('.').next().unwrap_or("peer").to_string();
            // Deterministic tiebreaker on the ids: exactly one side dials.
            if my_id > pid {
                tracing::info!(%peer, %addr, "paired — dialing");
                status::publish_pairing(format!("Connecting to {peer} ({})…", addr.ip()));
                loop {
                    match connect(Some(&addr.to_string())) {
                        Ok(()) => {
                            tracing::info!("peer disconnected; reconnecting in 2s");
                            status::publish_pairing(format!("Reconnecting to {peer}…"));
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "connect failed; retrying in 2s");
                            status::publish_error(format!("Connect failed: {e}"));
                        }
                    }
                    std::thread::sleep(Duration::from_secs(2));
                }
            }
            tracing::info!(%peer, "paired — the peer will connect to us");
            loop {
                std::thread::sleep(Duration::from_secs(3600));
            }
        }
        tracing::info!("no peer found yet; still searching… (the peer may still find US)");
    }
}

/// Persist a peer's reported screen size into our config, so the settings window
/// can show the real remote resolution. The client reports it on connect (like
/// Deskflow's DINF message).
fn record_peer_screen(name: &str, screen: (u32, u32), sh: &Shared) {
    let path = Config::default_path();
    if let Ok(mut cfg) = Config::load(&path) {
        if let Some(m) = cfg.machines.iter_mut().find(|m| m.name == name) {
            if m.screen != Some(screen) {
                m.screen = Some(screen);
                if cfg.save(&path).is_ok() {
                    *sh.cfg_mtime.lock().unwrap() = current_cfg_mtime();
                }
                tracing::info!(%name, width = screen.0, height = screen.1, "recorded peer screen size");
            }
        }
    }
}

/// Persist an adopted arrangement: my machine gets the peer on `my_edge`, the
/// peer machine gets the reciprocal, and the offset is stored — so the layout
/// survives restarts even though it was only ever configured on the peer.
/// Skips writing if the on-disk config already matches, and updates `cfg_mtime`
/// on save so our own write never triggers a `reload_arrangement` feedback loop.
fn record_peer_layout(peer: &str, my_edge: Edge, my_offset: i32, sh: &Shared) {
    let path = Config::default_path();
    let Ok(mut cfg) = Config::load(&path) else {
        return;
    };
    let me = cfg.name.clone();
    let before = cfg.clone();
    let set = |m: &mut crate::config::Machine, e: Edge, n: &str| {
        m.left = None;
        m.right = None;
        m.top = None;
        m.bottom = None;
        match e {
            Edge::Left => m.left = Some(n.into()),
            Edge::Right => m.right = Some(n.into()),
            Edge::Top => m.top = Some(n.into()),
            Edge::Bottom => m.bottom = Some(n.into()),
        }
    };
    let peer_owned = peer.to_string();
    for m in cfg.machines.iter_mut() {
        if m.name == me {
            set(m, my_edge, &peer_owned);
        } else if m.name == peer_owned {
            set(m, opposite(my_edge), &me);
        }
    }
    cfg.offset = my_offset;
    if cfg != before && cfg.save(&path).is_ok() {
        *sh.cfg_mtime.lock().unwrap() = current_cfg_mtime();
    }
}

/// Wire clipboard + file sync onto one (already-encrypted) bulk connection.
/// Blocks on the reader loop; returns when the peer disconnects.
/// `adopt` = always take the peer's arrangement (the dialer does; the listener
/// only takes it when it has none of its own).
fn serve_bulk(
    conn: BulkConn,
    hello: Option<BulkMsg>,
    sh: Shared,
    adopt: bool,
) -> anyhow::Result<()> {
    let last = clipboard::shared_last();
    let (out_tx, out_rx) = mpsc::sync_channel::<BulkMsg>(16);
    let (in_tx, in_rx) = mpsc::channel::<clipboard::Incoming>();

    // Send our own screen size first (client → server), before any other frame,
    // so the encrypted send-counter stays in sync with the peer's recv-counter.
    if let Some(h) = hello {
        let _ = out_tx.send(h);
    }
    // Let the input pump push refreshed Hellos (live re-arrangement).
    *sh.hello_tx.lock().unwrap() = Some(out_tx.clone());

    let mut wconn = conn.try_clone()?;
    std::thread::spawn(move || {
        while let Ok(msg) = out_rx.recv() {
            if wconn.send(&msg).is_err() {
                break;
            }
        }
    });
    let alive = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let last_apply = last.clone();
    std::thread::spawn(move || clipboard::apply(in_rx, last_apply));
    let watch_alive = alive.clone();
    std::thread::spawn(move || clipboard::watch(out_tx, last, watch_alive));

    let mut receiver = FileReceiver::new(std::env::temp_dir().join("sharecursor-clipboard"));
    let mut rconn = conn;
    loop {
        match rconn.recv() {
            Ok(BulkMsg::Clipboard(data)) => {
                let _ = in_tx.send(clipboard::Incoming::Data(data));
            }
            Ok(
                msg @ (BulkMsg::FileBegin { .. }
                | BulkMsg::FileChunk { .. }
                | BulkMsg::FileEnd { .. }),
            ) => match receiver.handle_with_path(&msg) {
                Ok(Some(dest_path)) => {
                    let _ = in_tx.send(clipboard::Incoming::Files(vec![dest_path]));
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(error = %e, "file receive failed");
                }
            },
            // Peer's Hello: its screen size (kept LIVE for the offset maths,
            // Deskflow's DINF pattern) and optionally its monitor arrangement —
            // adopt the mirrored version so the layout is only ever configured
            // on ONE machine.
            Ok(BulkMsg::Hello {
                name,
                screen,
                edge,
                offset,
                refresh,
                ..
            }) => {
                tracing::info!(peer = %name, width = screen.0, height = screen.1, "peer reported its screen size (Hello)");
                *sh.peer_screen.lock().unwrap() = screen;
                *sh.peer_name.lock().unwrap() = Some(name.clone());
                let ip = sh.peer_ip.lock().unwrap().clone();
                status::publish_connected(Some(name.clone()), ip, Some(screen));
                record_peer_screen(&name, screen, &sh);
                if let Some(their_edge) = edge {
                    let cur_border = *sh.border.lock().unwrap();
                    let cur_offset = sh.arrangement.lock().unwrap().1;
                    let have_own = cur_border.is_some();
                    let my_edge = opposite(their_edge);
                    let my_offset = -offset;
                    let changed = cur_border != Some(my_edge) || cur_offset != my_offset;
                    if (refresh || adopt || !have_own) && changed {
                        *sh.border.lock().unwrap() = Some(my_edge);
                        *sh.arrangement.lock().unwrap() = (
                            EdgeConfig::with_origin(
                                sh.bounds.min_x,
                                sh.bounds.min_y,
                                sh.bounds.width,
                                sh.bounds.height,
                                my_edge == Edge::Left,
                                my_edge == Edge::Right,
                                my_edge == Edge::Top,
                                my_edge == Edge::Bottom,
                            ),
                            my_offset,
                        );
                        record_peer_layout(&name, my_edge, my_offset, &sh);
                        tracing::info!(
                            ?my_edge,
                            my_offset,
                            "adopted the peer's monitor arrangement"
                        );
                    }
                }
            }
            Ok(_) => {}
            Err(e) => {
                alive.store(false, Ordering::Relaxed);
                tracing::warn!(error = %e, "bulk channel closed");
                let msg = e.to_string();
                if msg.contains("decrypt") {
                    status::publish_error("Pairing code mismatch (decrypt failed)");
                } else {
                    status::publish_disconnected("Peer disconnected; waiting for peer…");
                }
                sh.control.set_connected(false);
                *sh.hello_tx.lock().unwrap() = None;
                return Ok(());
            }
        }
    }
}

/// Coalesce adjacent `MouseMove` events inside a batch into a single relative
/// delta. This shrinks packet size and dramatically reduces OS injection calls
/// on 1000Hz-8000Hz mice without losing a single pixel of motion.
fn coalesce_moves(batch: &mut Vec<InputEvent>, ev: InputEvent) {
    if let InputEvent::MouseMove { dx, dy } = ev {
        if let Some(InputEvent::MouseMove {
            dx: prev_dx,
            dy: prev_dy,
        }) = batch.last_mut()
        {
            *prev_dx = prev_dx.saturating_add(dx);
            *prev_dy = prev_dy.saturating_add(dy);
            return;
        }
    }
    batch.push(ev);
}

/// The SYMMETRIC input pump — identical on both machines.
///
/// Split into two event-driven paths sharing a cloned UDP socket:
///  * **Receiver thread**: blocks directly on `udp.recv()` (250ms timeout only
///    to observe disconnects) and injects incoming peer input with zero polling
///    delay and zero `sleep`.
///  * **Sender loop**: blocks on `rx.recv_timeout(250ms)` and wakes in
///    microseconds on captured input or state transitions (`my_away`,
///    `send_peer_home`), coalescing consecutive `MouseMove` deltas before
///    sending. Idle CPU wakeups drop from ~667 Hz to ~4 Hz.
fn run_peer_input(
    udp: &InputChannel,
    rx: &Receiver<capture::CaptureMsg>,
    sh: &Shared,
    cfg_name: &str,
    initial_peer: Option<SocketAddr>,
) -> anyhow::Result<()> {
    let control = &sh.control;
    let session_start = Instant::now();
    let peer_slot = Arc::new(Mutex::new(initial_peer));
    let last_udp_rx_ns = Arc::new(AtomicU64::new(0));

    // ---- Dedicated UDP receiver + injector thread (zero polling delay) ----
    let udp_rx = udp.try_clone()?;
    udp_rx.set_read_timeout(Some(Duration::from_millis(250)))?;
    let rx_sh = sh.clone();
    let rx_peer = peer_slot.clone();
    let rx_last_ns = last_udp_rx_ns.clone();
    let recv_thread = std::thread::spawn(move || -> anyhow::Result<()> {
        let mut injector = crate::emit::Injector::new()?;
        let mut buf = [0u8; 2048];
        let control = &rx_sh.control;
        while control.is_connected() {
            match udp_rx.recv(&mut buf) {
                Ok(Some((pkt, from))) => {
                    rx_last_ns.store(session_start.elapsed().as_nanos() as u64, Ordering::Relaxed);
                    {
                        let mut p = rx_peer.lock().unwrap();
                        if *p != Some(from) {
                            tracing::info!(%from, "peer input channel online");
                            *p = Some(from);
                        }
                    }
                    match pkt.msg {
                        InputMsg::Ping { nonce, echo_nanos } => {
                            let _ = udp_rx.send_to(InputMsg::Pong { nonce, echo_nanos }, from);
                        }
                        // The peer's physical input drives MY real cursor.
                        InputMsg::Events(events) => {
                            for ev in events {
                                if let Err(e) = injector.apply(ev) {
                                    tracing::warn!(error = %e, "inject failed");
                                }
                            }
                        }
                        // The peer's pointer arrives on my screen.
                        InputMsg::PointerEnter { edge, pos, span } => {
                            if control.my_away.swap(false, Ordering::Relaxed) {
                                control.remote_reclaimed.store(true, Ordering::Release);
                            }
                            let already_visiting = control.peer_away.swap(true, Ordering::Relaxed);
                            *control.host_span.lock().unwrap() = Some((edge, span));
                            if !already_visiting {
                                control.host_armed.store(false, Ordering::Relaxed);
                                let (ex, ey) = entry_point_in(rx_sh.bounds, edge, pos);
                                let _ = injector.move_to(ex, ey);
                                tracing::info!(?edge, ex, ey, "peer pointer entered my screen");
                            }
                        }
                        InputMsg::Pong { .. } => {}
                        // An away-state ends.
                        InputMsg::PointerEnd { pos } => {
                            if control.my_away.swap(false, Ordering::Relaxed) {
                                control.remote_reclaimed.store(true, Ordering::Release);
                                control.arm_cooldown(EDGE_COOLDOWN);
                                let border = rx_sh.border.lock().unwrap().unwrap_or(Edge::Right);
                                *control.return_to.lock().unwrap() = pos.map(|p| (border, p));
                                capture::ensure_cursor_visible();
                                // macOS re-shows + warps in capture; elsewhere warp here.
                                #[cfg(not(target_os = "macos"))]
                                if let Some(p) = pos {
                                    let (ex, ey) = entry_point_in(rx_sh.bounds, border, p);
                                    let _ = injector.move_to(ex, ey);
                                }
                                tracing::info!("my pointer came home");
                            } else if control.peer_away.swap(false, Ordering::Relaxed) {
                                control.arm_cooldown(EDGE_COOLDOWN);
                                *control.host_span.lock().unwrap() = None;
                                tracing::info!("peer reclaimed its pointer");
                            }
                        }
                    }
                }
                Ok(None) => {}
                Err(_) => {} // 250ms timeout; loop re-checks `connected`
            }
        }
        Ok(())
    });

    // ---- Event-driven sender loop (blocks on capture channel, zero 1ms poll) ----
    let mut prev_my_away = false;
    let mut away_since: Option<Instant> = None;
    let mut last_away_ping = Instant::now();
    let mut last_cfg_check = Instant::now();
    let mut last_keepalive = Instant::now();
    let mut batch: Vec<InputEvent> = Vec::with_capacity(32);

    let result: anyhow::Result<()> = loop {
        if !control.is_connected() {
            tracing::info!("peer disconnected; ending input session");
            break Ok(());
        }

        // Wait for the next captured event or state-change wakeup (instantaneous),
        // waking periodically (250ms) when idle for timers & disconnect checks.
        batch.clear();
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(capture::CaptureMsg::Event(ev)) => coalesce_moves(&mut batch, ev),
            Ok(capture::CaptureMsg::StateChanged) => {}
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break Ok(()),
        }
        // Drain any additional queued events without blocking and coalesce moves.
        while let Ok(msg) = rx.try_recv() {
            if let capture::CaptureMsg::Event(ev) = msg {
                coalesce_moves(&mut batch, ev);
            }
        }

        if !control.is_connected() {
            tracing::info!("peer disconnected; ending input session");
            break Ok(());
        }

        let peer = *peer_slot.lock().unwrap();
        let now = Instant::now();

        // Sync remote-initiated reclaim without echoing a redundant PointerEnd.
        if control.remote_reclaimed.swap(false, Ordering::Acquire) {
            prev_my_away = false;
            away_since = None;
        }

        // Dead-man's switch: while our pointer is on the peer (`my_away`),
        // actively ping every 500ms; if we hear NO UDP packet from the peer
        // for 3 seconds, automatically reclaim local mouse/keyboard so the
        // user can NEVER stay locked out if the peer stalls or drops UDP.
        if control.my_away.load(Ordering::Relaxed) {
            if let Some(p) = peer {
                if now.duration_since(last_away_ping) >= Duration::from_millis(500) {
                    last_away_ping = now;
                    let _ = udp.send_to(
                        InputMsg::Ping {
                            nonce: 0,
                            echo_nanos: 0,
                        },
                        p,
                    );
                }
            }
            let elapsed_ns = session_start.elapsed().as_nanos() as u64;
            let last_rx_ns = last_udp_rx_ns.load(Ordering::Relaxed);
            let since_last_rx = Duration::from_nanos(elapsed_ns.saturating_sub(last_rx_ns));
            if away_since.is_some_and(|t| now.duration_since(t) >= Duration::from_secs(3))
                && since_last_rx >= Duration::from_secs(3)
            {
                control.my_away.store(false, Ordering::Relaxed);
                control.arm_cooldown(EDGE_COOLDOWN);
                *control.return_to.lock().unwrap() = None;
                capture::ensure_cursor_visible();
                away_since = None;
                prev_my_away = false;
                tracing::warn!("peer UDP unresponsive for 3s; auto-reclaimed local cursor");
            }
        }

        // "Connect first, arrange after": watch the config every 2s; when the
        // settings window saves, reload the arrangement live + push to peer.
        if now.duration_since(last_cfg_check) >= Duration::from_secs(2) {
            last_cfg_check = now;
            let m = current_cfg_mtime();
            let mut last_m = sh.cfg_mtime.lock().unwrap();
            if m != *last_m {
                *last_m = m;
                drop(last_m);
                reload_arrangement(cfg_name, sh);
            }
        }

        // Periodic keep-alive + status.toml refresh every 3s.
        if now.duration_since(last_keepalive) >= Duration::from_secs(3) {
            last_keepalive = now;
            if let Some(p) = peer {
                let _ = udp.send_to(
                    InputMsg::Ping {
                        nonce: 0,
                        echo_nanos: 0,
                    },
                    p,
                );
            }
            let pname = sh.peer_name.lock().unwrap().clone();
            let pip = sh.peer_ip.lock().unwrap().clone();
            let pscr = *sh.peer_screen.lock().unwrap();
            status::publish_connected(pname, pip, (pscr.0 > 0 && pscr.1 > 0).then_some(pscr));
        }

        // ---- capture: the visiting pointer crossed home ----
        if let Some(perp) = control.send_peer_home.lock().unwrap().take() {
            if let Some(p) = peer {
                let _ = udp.send_to(release_all_modifiers(), p);
                let msg = if perp == i32::MAX {
                    InputMsg::PointerEnd { pos: None } // hotkey: no position
                } else {
                    let (_, offset) = *sh.arrangement.lock().unwrap();
                    let ps = *sh.peer_screen.lock().unwrap();
                    let border = sh.border.lock().unwrap().unwrap_or(Edge::Right);
                    let cdim = perp_dim(border, ps.0, ps.1);
                    InputMsg::PointerEnd {
                        pos: Some(map_to_client(perp, offset, cdim)),
                    }
                };
                // Send PointerEnd twice so a single dropped UDP packet cannot
                // strand the peer in `my_away = true`.
                let _ = udp.send_to(msg.clone(), p);
                let _ = udp.send_to(msg, p);
            }
            *control.host_span.lock().unwrap() = None;
        }

        // ---- capture: my pointer went away / was reclaimed ----
        let my_away = control.my_away.load(Ordering::Relaxed);
        if my_away != prev_my_away {
            away_since = my_away.then(Instant::now);
            if let Some(p) = peer {
                let _ = udp.send_to(release_all_modifiers(), p);
                if my_away {
                    let (_, offset) = *sh.arrangement.lock().unwrap();
                    let ps = *sh.peer_screen.lock().unwrap();
                    let (edge_out, pos, span) = match *control.entry.lock().unwrap() {
                        Some((edge, perp)) => {
                            let cdim = perp_dim(edge, ps.0, ps.1);
                            let sdim = perp_dim(edge, sh.bounds.width, sh.bounds.height) as i32;
                            (
                                edge,
                                map_to_client(perp, offset, cdim),
                                client_return_span(offset, sdim, cdim as i32),
                            )
                        }
                        None => {
                            // Hotkey push: enter at the peer's centre.
                            let border = sh.border.lock().unwrap().unwrap_or(Edge::Right);
                            let cdim = perp_dim(border, ps.0, ps.1);
                            let sdim = perp_dim(border, sh.bounds.width, sh.bounds.height) as i32;
                            (
                                border,
                                cdim as i32 / 2,
                                client_return_span(offset, sdim, cdim as i32),
                            )
                        }
                    };
                    let enter = InputMsg::PointerEnter {
                        edge: opposite(edge_out),
                        pos,
                        span,
                    };
                    // Send twice so a single dropped UDP packet cannot leave
                    // us in `my_away = true` while the peer never got PointerEnter.
                    let _ = udp.send_to(enter.clone(), p);
                    let _ = udp.send_to(enter, p);
                } else {
                    // Hotkey reclaim — tell the peer the visit ended.
                    let _ = udp.send_to(InputMsg::PointerEnd { pos: None }, p);
                }
            }
            prev_my_away = my_away;
        }

        // ---- forward my captured input while my pointer is away ----
        if !batch.is_empty() {
            if let Some(p) = peer {
                let to_send = std::mem::take(&mut batch);
                let _ = udp.send_to(InputMsg::Events(to_send), p);
            }
        }
    };

    control.set_connected(false);
    match recv_thread.join() {
        Ok(Err(e)) => Err(e),
        _ => result,
    }
}

/// Listener peer: accepts the connection. At runtime both sides are identical
/// (symmetric ShareMouse-style control) — "server" only means "listens".
pub fn serve(bind: &str) -> anyhow::Result<()> {
    let cfg = load_config()?;
    let psk = cfg.psk.clone().into_bytes();
    let bind_addr = resolve(bind)?;
    tracing::info!(%bind_addr, name = %cfg.name, "listening; both machines' mice/keyboards work — push through the shared edge");
    tracing::info!("grant Accessibility permission on macOS for capture to work");

    let sh = build_shared(&cfg);

    // Advertise over mDNS so peers can find us without an IP.
    let my_id = Config::ensure_device_id(&Config::default_path());
    let _advert = discovery::advertise(&cfg.name, bind_addr.port(), &my_id)
        .map_err(|e| tracing::warn!(error = %e, "mDNS advertise failed"))
        .ok();

    let listener = TcpListener::bind(bind_addr)?;
    loop {
        let (stream, _) = listener.accept()?;
        let peer_ip = stream
            .peer_addr()
            .map(|a| a.ip().to_string())
            .unwrap_or_default();
        let (conn, input_sess) = match BulkConn::handshake(stream, &psk, Role::Responder) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(%peer_ip, error = %e, "handshake/auth failed; check the PSK");
                continue;
            }
        };
        tracing::info!(%peer_ip, "peer authenticated (encrypted session established)");

        // Give each accepted session its own `Control` and `hello_tx` so a
        // previous session's dying `serve_bulk` thread can never clear the new
        // session's `connected` flag.
        let session_sh = Shared {
            control: Arc::new(Control::new()),
            arrangement: sh.arrangement.clone(),
            border: sh.border.clone(),
            peer_screen: sh.peer_screen.clone(),
            peer_name: Arc::new(Mutex::new(None)),
            peer_ip: Arc::new(Mutex::new(Some(peer_ip.clone()))),
            bounds: sh.bounds,
            main_screen: sh.main_screen,
            hello_tx: Arc::new(Mutex::new(None)),
            cfg_mtime: sh.cfg_mtime.clone(),
        };
        status::publish_connected(None, Some(peer_ip.clone()), None);

        // Only attach the singleton global capture once a peer is actually
        // authenticated, so local mouse/keyboard can never be swallowed while
        // waiting for a connection. Dropping `_capture_guard` detaches capture
        // and resets `Control` if the session ends.
        session_sh.control.set_connected(true);
        let (tx, rx) = mpsc::channel();
        let _capture_guard = capture::attach(capture::CaptureSession {
            tx,
            control: session_sh.control.clone(),
            arrangement: session_sh.arrangement.clone(),
            main_screen: session_sh.main_screen,
            bounds: session_sh.bounds,
            peer_screen: session_sh.peer_screen.clone(),
        });

        // Bulk channel: clipboard/files + Hello exchange (we send ours too, so
        // the dialer can adopt our arrangement). Keep a clone so we can shut
        // the socket down cleanly if `run_peer_input` exits first.
        let bulk_closer = conn.try_clone().ok();
        let hello = my_hello(&cfg.name, &session_sh, false);
        let sh_bulk = session_sh.clone();
        std::thread::spawn(move || {
            // Listener only adopts the peer's layout when it has none itself.
            let _ = serve_bulk(conn, Some(hello), sh_bulk, false);
        });

        // Encrypted UDP input channel for this session.
        let udp = InputChannel::bind(bind_addr, None)?.with_cipher(Arc::new(input_sess));
        if let Err(e) = run_peer_input(&udp, &rx, &session_sh, &cfg.name, None) {
            tracing::warn!(error = %e, "input session ended; awaiting a new peer");
            if e.to_string().contains("NoPermission") {
                status::publish_error("macOS Accessibility permission required");
            } else {
                status::publish_error(format!("Input error: {e}"));
            }
        }
        if let Some(c) = bulk_closer {
            c.shutdown();
        }
    }
}

/// Client: receives input batches and injects them locally. `server` overrides
/// the config's `server_host`; either may omit the port (config `port` used).
pub fn connect(server: Option<&str>) -> anyhow::Result<()> {
    let cfg = load_config()?;
    let psk = cfg.psk.clone().into_bytes();
    let with_port = |h: &str| -> String {
        if h.contains(':') {
            h.to_string()
        } else {
            format!("{h}:{}", cfg.port)
        }
    };
    let server_addr = match server
        .map(|s| s.to_string())
        .or_else(|| cfg.server_host.clone())
    {
        Some(host) => resolve(&with_port(&host))?,
        None => {
            tracing::info!("no server configured; searching via mDNS (3s)…");
            discovery::discover(Duration::from_secs(3))?.ok_or_else(|| {
                anyhow::anyhow!("no server found via mDNS; pass a host or set `server_host`")
            })?
        }
    };
    tracing::info!(%server_addr, name = %cfg.name, "connecting; grant Accessibility permission on macOS");

    // Handshake over TCP first, then key both channels from it.
    let stream = TcpStream::connect(server_addr)?;
    let (conn, input_sess): (BulkConn, Session) =
        BulkConn::handshake(stream, &psk, Role::Initiator)?;
    tracing::info!("authenticated with peer (encrypted session established)");

    let sh = build_shared(&cfg);
    *sh.peer_ip.lock().unwrap() = Some(server_addr.ip().to_string());
    status::publish_connected(None, Some(server_addr.ip().to_string()), None);

    // SYMMETRIC: the dialer attaches to the process-wide singleton capture
    // once authenticated. Dropping `_capture_guard` detaches it cleanly on
    // disconnect or reconnect.
    sh.control.set_connected(true);
    let (tx, rx) = mpsc::channel();
    let _capture_guard = capture::attach(capture::CaptureSession {
        tx,
        control: sh.control.clone(),
        arrangement: sh.arrangement.clone(),
        main_screen: sh.main_screen,
        bounds: sh.bounds,
        peer_screen: sh.peer_screen.clone(),
    });

    // Bulk channel: clipboard/files + Hello exchange. The dialer adopts the
    // listener's arrangement, so you only configure the layout on one machine.
    let hello = my_hello(&cfg.name, &sh, false);
    let sh_bulk = sh.clone();
    std::thread::spawn(move || {
        if let Err(e) = serve_bulk(conn, Some(hello), sh_bulk, true) {
            tracing::warn!(error = %e, "bulk channel closed");
        }
    });

    // Encrypted UDP input channel; announce ourselves so the listener learns
    // our address, then run the same symmetric pump as the listener.
    let channel = InputChannel::bind("0.0.0.0:0".parse().unwrap(), Some(server_addr))?
        .with_cipher(Arc::new(input_sess));
    channel.send(InputMsg::Ping {
        nonce: 0,
        echo_nanos: 0,
    })?;

    run_peer_input(&channel, &rx, &sh, &cfg.name, Some(server_addr))
}
