# Architecture

## Goals (in priority order)

1. **Lowest possible input lag.** This is the headline feature; every design
   choice defers to it.
2. **Cross-platform:** macOS ⇄ Windows (Linux best-effort).
3. **Secure by default:** authenticated encryption on every channel.
4. **Open source & self-hostable:** no accounts, no cloud, LAN-only.
5. **Feature-complete vs. paid tools:** clipboard + file transfer + seamless
   edge switching.

## The big picture (symmetric P2P)

At runtime both machines are **symmetric** (ShareMouse-style): each peer runs
the same input capture, injection, and bulk-sync pipeline. "Server" (`serve`)
and "Client" (`connect`) only determine which side listens on TCP vs. dials;
`pair` discovers the peer over mDNS and breaks the tie deterministically by
`device_id`.

```
         PEER A (listener or dialer)                   PEER B (dialer or listener)
   ┌────────────────────────────────────────┐     ┌────────────────────────────────────────┐
   │ capture.rs (singleton rdev::grab)      │     │ capture.rs (singleton rdev::grab)      │
   │   attaches only while peer connected   │     │   attaches only while peer connected   │
   │   swallows local input when my_away    │     │   swallows local input when my_away    │
   │        │               ▲               │     │        │               ▲               │
   │        ▼ mpsc          │ Control       │     │        ▼ mpsc          │ Control       │
   │   run_peer_input ◄─────┴──► emit.rs    │ UDP │   run_peer_input ◄─────┴──► emit.rs    │
   │   (InputChannel, encrypted UDP) ◄──────┼─────┼──────► (InputChannel, encrypted UDP)   │
   ├────────────────────────────────────────┤ TCP ├────────────────────────────────────────┤
   │ clipboard.rs / filexfer.rs / Hello ────┼─────┼──── clipboard.rs / filexfer.rs / Hello │
   │   (BulkConn, encrypted TCP)            │     │       (BulkConn, encrypted TCP)        │
   └────────────────────────────────────────┘     └────────────────────────────────────────┘
                 ▲ mDNS advertise / browse                     ▲ mDNS advertise / browse
```

## Why two channels?

Input and bulk data have opposite requirements:

| | Input (mouse/keys) | Bulk (clipboard/files/Hello) |
|---|---|---|
| Needs | lowest latency | reliable, ordered delivery |
| Tolerates loss? | yes (next move supersedes) | no |
| Transport | **UDP** | **TCP** |
| Why | no head-of-line blocking; a dropped move is irrelevant a millisecond later | a lost clipboard byte corrupts the paste |

Mixing them would force the fast path to wait for retransmits of the slow path.
Keeping them separate is the single most important latency decision — see
[DECISIONS.md #1](./DECISIONS.md).

## Crate layout

```
crates/
  protocol/   # shared, dependency-light: wire types + crypto. No OS calls.
  app/        # the binary: transport, capture/emit, features, CLI, tray, GUI.
```

`protocol` is deliberately tiny and platform-agnostic so it can be unit-tested
anywhere and reused (e.g. a future mobile client). `app` holds everything that
touches the OS or the network.

## Module map (`crates/app/src`)

| Module | Responsibility | Feature |
|---|---|---|
| `main.rs` | CLI parsing (`clap`); subcommand dispatch; no-arg → tray | core |
| `transport.rs` | UDP `InputChannel`: framing, seq numbers, ChaCha20-Poly1305 | core |
| `bench.rs` | Loopback latency benchmark (the primary metric) | core |
| `bulk.rs` | TCP `BulkConn`: length-prefixed frames, X25519+PSK handshake, encryption | core |
| `filexfer.rs` | Chunked file send + reassembly (`received/`) | core |
| `config.rs` | TOML settings + **monitor manager** (machine/edge layout + `offset`) | core |
| `edge.rs` | Screen-edge hit detection, overlap validation (`crossing_allowed`), coordinate mapping | core |
| `control.rs` | Shared symmetric control state (`connected`, `my_away`, `peer_away`, entry/return spans) | core |
| `capture.rs` | Process-wide singleton `rdev::grab` + RAII `CaptureGuard`; macOS cursor hide/warp | `native` |
| `emit.rs` | `enigo` input injection + Mac `Cmd` ⇄ Windows `Ctrl` modifier swap | `native` |
| `keymap.rs` | `rdev` ⇄ portable `Key` ⇄ `enigo` translation | `native` |
| `clipboard.rs` | Bidirectional clipboard sync (text + raw RGBA image) | `native` |
| `discovery.rs` | mDNS advertise/browse (`mdns-sd`) | `native` |
| `run.rs` | Wires `pair` / `serve` / `connect`, `run_peer_input`, and `serve_bulk` | `native` |
| `service.rs` | Login service installation (macOS LaunchAgent / Windows `Run` registry) | `native` |
| `tray.rs` | Menu-bar / system-tray front-end (`tao` + `tray-icon`) | `tray` |
| `gui.rs` | Visual settings & monitor-arrangement window (`eframe`/`egui`, separate process) | `gui` |

Core modules build and test with `--no-default-features`, which CI uses for
fast, permissionless unit tests.

## Feature flags

| Flag | Pulls in | Purpose |
|---|---|---|
| `native` (default) | `enigo`, `rdev`, `arboard`, `mdns-sd` | real input, clipboard, mDNS discovery |
| `tray` | `native` + `tray-icon`, `tao` | menu-bar / system-tray app |
| `gui` | `native` + `eframe` | visual settings & monitor-arrangement window |

## Control flow: how input reaches the peer

1. **Session attach:** After the TCP X25519+PSK handshake succeeds, `serve()` or
   `connect()` sets `control.set_connected(true)` and attaches a
   `CaptureSession` via `capture::attach(...)`. The process spawns at most **one**
   `rdev::grab` thread, regardless of whether `pair()`, `serve()`, `connect()`,
   or reconnect retries are running.
2. **Capture & swallow:** When `control.is_connected()` and `control.my_away`
   are both true, `capture.rs` translates events to portable `InputEvent`s,
   pushes them over an `mpsc` channel, and suppresses local input. On macOS the
   cursor is parked at the centre, hidden, and **decoupled** from the mouse
   (`CGAssociateMouseAndMouseCursorPosition(false)`); the raw HID delta on each
   event is forwarded, so the hidden cursor never drifts over local UI or onto
   another display. When no peer is connected, `capture.rs` passes all local
   input straight through.
3. **Coalesce & seal:** `run.rs::run_peer_input` drains the tick's events into
   one `InputMsg::Events` batch and `transport.rs` seals + sends it over UDP.
4. **Decrypt & inject:** On the peer, `transport.rs` decrypts, drops out-of-order
   `Events` packets by sequence number, and `emit.rs` injects each event via
   `enigo`.

## Control handoff & disconnect safety

Two ways control moves between peers (only while `control.is_connected()`):

- **Automatic edge switch:** `edge.rs` detects the local cursor hitting a
  bordered screen edge inside the valid overlap span (`crossing_allowed`) →
  `capture.rs` flips `my_away = true` and `run_peer_input` sends
  `InputMsg::PointerEnter` (with the opposite entry edge, mapped coordinate, and
  allowed return span).
- **Escape / toggle hotkeys:** Holding **both Shift keys** (`LShift + RShift`,
  reliable on macOS and Windows) or pressing **F12** toggles or reclaims
  control.

Return is symmetric: when the visiting pointer (`peer_away`) moves inward past
the arming margin (`60 px`) and crosses back through its entry edge within the
allowed span, the host clears `peer_away` and sends `InputMsg::PointerEnd`.

**Disconnect recovery:** When the TCP bulk connection closes, `serve_bulk` calls
`control.set_connected(false)`, resetting `my_away`/`peer_away`, terminating
`run_peer_input`, and dropping `CaptureGuard` (which detaches the session and
restores macOS cursor visibility immediately).

## Where the latency actually goes

Measured on loopback with `sharecursor bench --encrypted`:

- Transport (serialize + seal + socket + open + deserialize): **~6.5 µs one-way**
- Encryption adds **~20 ns** (ChaCha20-Poly1305 on tiny packets).

So on a real LAN, end-to-end input lag is dominated by the network RTT
(~0.2–1 ms) and OS event injection — not our code. This is the whole point of
the UDP + dedicated-blocking-socket + per-tick-coalescing design.
