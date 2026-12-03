# Changelog

All notable changes to ShareCursor are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project follows
[Semantic Versioning](https://semver.org/). See
[docs/RELEASING.md](./docs/RELEASING.md) for the release process.

## [Unreleased]

## [0.6.8] - 2026-12-03

### Added
- **Cross-machine file copy & paste** — press `Cmd+C` on a file in macOS Finder
  and `Ctrl+V` in Windows Explorer (or vice versa). Regular files up to 200 MiB
  stream over the encrypted TCP bulk channel into a temporary staging folder
  and are placed directly onto the receiver's clipboard (`arboard` file list).
- **macOS `public.jpeg` clipboard support** — macOS image clipboard now reads
  `public.png` → `public.jpeg` → `public.tiff` in priority order.

## [0.6.7] - 2026-12-03

### Fixed
- **macOS screenshot & PNG clipboard sync** — `arboard 3.6` only checked
  `NSPasteboardTypeTIFF`, missing `public.png` written by macOS screenshots
  (`Cmd+Ctrl+Shift+4`), WeChat, Snipaste, and browsers. Added direct
  `NSPasteboard` `public.png` reading, `changeCount` polling optimization, and
  automatic 2× downscaling for oversized Retina screenshots (>56 MiB raw RGBA).
- **Windows silent crash (`clamp(0, -1)` panic)** — guarded `entry_point`,
  `map_to_client`, and `map_to_server` against zero peer dimensions before
  `Hello` arrives.

### Added
- **Persistent runtime & panic log file** — writes logs and Rust panic
  backtraces to `sharecursor.log` alongside `config.toml` on both macOS and
  Windows (auto-truncated at 2 MiB).

## [0.6.6] - 2026-12-03

### Fixed
- **Clipboard text & image sync reliability** — check images before fallback
  text/URL representations so screenshots and browser-copied images actually
  sync; serialize `arboard` I/O with a shared lock and retry transient
  `OpenClipboard` errors on Windows; re-hash after `set_image` with a brief
  suppression window to stop macOS/Windows color-space echo loops; cap raw RGBA
  payloads below `MAX_FRAME`; and stop `clipboard::watch` cleanly on disconnect.
- **Anti-hijack safety guards** — 3-second UDP dead-man's switch automatically
  reclaims local control if the peer goes unresponsive while `my_away`, triple-
  tap `Escape` panic escape, and redundant `PointerEnter`/`PointerEnd` sends.

## [0.6.5] - 2026-12-03

### Fixed
- **macOS mouse long-press & drag completely broken** — `rdev 0.5.3` omitted
  `LeftMouseDragged` / `RightMouseDragged` / `OtherMouseDragged` from its macOS
  event conversion, dropping all pointer movement while any mouse button was
  held (breaking screenshots, window dragging, and text selection on Windows).
  Replaced macOS `rdev::grab` with a native `CGEventTap` that captures all
  mouse drag events, middle/extra mouse buttons, full modifier bitmasks, and
  automatically re-enables itself if macOS disables the tap on timeout.

## [0.6.4] - 2026-12-02

### Added
- **Multi-monitor display enumeration & outer-edge switching** — macOS
  (CoreGraphics) and Windows (`EnumDisplayMonitors`) now detect all attached
  physical displays, render them at their true relative positions in Settings,
  and restrict edge hand-off to the true virtual-desktop outer bounds so
  internal seams between local displays never misfire.
- **Real-time connection status in tray & Settings** — `status.toml` + live
  in-process observer immediately updates the menu bar / system tray (`●
  Connected`, `○ Searching`, `⚠ Error`) and displays a color-coded live status
  banner in the Settings window.
- **Upgraded Settings & Monitor Manager UI** — card-based layout, pairing-code
  Copy button, live display refresh, green active crossing-seam indicator on
  the monitor canvas, and restart-needed feedback on Save.

## [0.6.3] - 2026-12-02

### Fixed
- **Edge ping-pong bounce-back** — added a 300ms cooldown after a pointer
  returns home or a visitor leaves, and increased the entry inset from 2px to
  8px so border jitter no longer bounces control back across screens.
- **Smooth macOS mouse long-press & drag on Windows** — replaced per-pixel
  `CGWarpMouseCursorPosition` calls with margin-based warping (only re-centring
  when near screen edges) and integer-stepped sub-pixel accumulation.
- **Infinite `Hello` / `config.toml` reload loop** — `record_peer_layout` now
  skips no-op writes and updates the shared `cfg_mtime`, preventing peers from
  re-broadcasting `Hello(refresh = true)` every 2 seconds.
- **Session isolation & clean socket shutdown** — each accepted peer session
  now gets its own `Control` instance, logs concrete `serve_bulk` errors, and
  shuts down the TCP socket when `run_peer_input` exits.

## [0.6.2] - 2026-12-02

### Fixed
- **Duplicate global input grabs in auto-pairing and tray** — `capture::attach`
  now maintains a single process-wide `rdev::grab` thread with an RAII
  `CaptureGuard`, and `tray.rs` guards `spawn_pair()` against duplicate starts,
  eliminating competing OS event taps that could lock up mouse/keyboard input.
- **Mouse freeze when disconnected or before pairing** — input hand-off and
  suppression are now strictly gated on an active peer session
  (`Control::connected`), `peer_screen` no longer defaults to a fabricated
  `(1920, 1080)`, and TCP disconnect immediately resets away state and restores
  macOS cursor visibility.

### Changed
- **Architecture & protocol documentation** — updated `docs/ARCHITECTURE.md`,
  `mintlify/concepts/architecture.mdx`, and `docs/PROTOCOL.md` to match the
  current symmetric P2P runtime, module map, and protocol v5.

## [0.6.1] - 2026-10-24

### Fixed
- **Mouse freezing at screen edges** — the edge hand-off guard is now enforced
  in the live capture path: a crossing into "pointer away" is rejected when the
  layout is stale or degenerate (zero screen sizes, screens that only touch at
  a corner, cursor outside the real overlap span), so the cursor can no longer
  get stuck on an arrangement that doesn't exist.

### Added
- **Build artifacts CI workflow** — every push/pull request touching code or
  packaging builds the macOS `.dmg` and Windows `.exe` installer and uploads
  them as downloadable workflow artifacts (no tag or release needed).

## [0.6.0] - 2026-08-29

First stable release under the ShareCursor name.

### Added
- **Privacy-friendly website analytics** — Umami pageview tracking across the
  GitHub Pages site, with separate release-page click events for macOS, Windows,
  guides, and comparison pages.
- **Public privacy and support pages** — documents local app data handling,
  cookieless website analytics, support routes, and private vulnerability
  reporting.
- **Machine-readable website content** — Markdown mirrors, `llms.txt`, and a
  deterministic `llms-full.txt` generated and checked by CI.
- **Square brand assets** — web manifest icons at 192 and 512 pixels plus a
  1024-pixel app-listing source image.
- **Search-focused website guides** — an evidence-based 2026 Synergy alternatives
  comparison and a Mac-to-Windows clipboard-sharing guide, plus stronger homepage
  targeting, internal links, metadata, and current sitemap dates.
- **Symmetric control (ShareMouse-style)** — both machines are equals: use
  EITHER machine's mouse & keyboard, whichever you grab. Exactly one pointer is
  "away" at a time; the visited machine's real cursor is driven directly, so
  crossings feel like real adjacent monitors. (Protocol v4.)
- **Zero-config auto-pairing** — both machines advertise + search on the LAN
  and connect automatically: no IPs, no role picking (`sharecursor pair`, and
  the default when no role is set).
- **One-machine layout setup** — the monitor arrangement is exchanged in the
  handshake; the other machine adopts the mirrored layout automatically.
- **Real-monitor overlap edges** — crossing only happens where the two screens
  actually overlap (with the arrangement offset); elsewhere the edge is a wall.
- **Fully dynamic screen sizes** — always live-detected, reported in the
  handshake, never typed by hand.
- **Background service** — `sharecursor install-service` auto-starts ShareCursor
  on login (macOS LaunchAgent / Windows startup), no terminal needed.
- **Server/Client/auto role selector** + no-overlap monitor arrangement UI.
- **Brand icon** everywhere: tray, settings window, site favicon, macOS .app
  icon and the Windows .exe/installer icon.
- **Seamless macOS cursor switching** — while the client has control the local
  Mac cursor is hidden and pinned (Deskflow technique: `SetsCursorInBackground`
  + warp-to-centre + live position), so the pointer truly *leaves* one screen
  and appears on the other instead of mirroring.
- **Visual settings & monitor-arrangement window** (`gui` feature) — drag the two
  monitors to lay them out like macOS Displays; ShareCursor computes the edge
  adjacency and saves the config. Opened from the tray **Settings**.
- **Automatic remote screen size** — the client reports its resolution on connect
  (like Deskflow's DINF), so the arrangement window shows the real size.

### Changed
- **Project identity and website domain** — renamed the application, executables,
  packages, installers, documentation, and repository references to ShareCursor.
  The canonical website URL is now `https://sharecursor.com/`.
- **Development status and contribution guidance** — the website, README, and
  documentation now explain that compatibility may vary during active
  development and link to bug reports, feedback, and pull requests. GitHub issue
  forms now ask only for the details needed to start triage.
- **Release packaging** — standardized the application and installer version at
  0.6.0, adopted the permanent `com.sharecursor.app` macOS bundle identifier,
  and added generated SHA-256, Scoop, and Homebrew release metadata.

### Fixed
- mDNS advertisements now include the stable device ID used to identify peers.
- Stuck modifier keys (Ctrl/Alt "Alt+Tab" bug) after a control hand-off — all
  modifiers are now released on every switch.
- Windows: hide the stray console window when launched as the tray app.
- Cursor-return edge is now the opposite of the exit edge (fixes not being able
  to return control).

## [0.1.0] - 2026-07-06

First release. A complete, low-latency, open-source software KVM.

### Added
- **Input sharing** — one keyboard & mouse across macOS ⇄ Windows, via rdev
  capture + enigo injection, with a portable cross-platform key mapping.
- **Low-latency transport** — hybrid UDP (input) + TCP (bulk) with sequence
  numbers and per-tick event coalescing; ~6 µs one-way loopback overhead.
- **Real control handoff** — rdev `grab` swallows local input while the client
  has control; F12 toggle plus automatic screen-edge switching in both
  directions (client auto-returns via cursor tracking).
- **Encryption** — X25519 + pre-shared-key handshake + ChaCha20-Poly1305 on both
  channels; measured ~20 ns latency cost.
- **Clipboard sync** — text and images (raw RGBA), with echo suppression.
- **File transfer** — chunked, offset-based, path-traversal-safe (`send-file`,
  received into `./received/`).
- **Settings + monitor manager** — TOML config describing the machine/edge
  layout, PSK, and port (`init-config`).
- **mDNS discovery** — zero-config peer finding (`discover`, or `connect` with no
  host).
- **GUI** — macOS menu-bar status item / Windows system tray (`--features tray`).
- **Installers** — universal macOS `.dmg` and Windows `.exe`, built and published
  by CI on tag. No Rust required for end users.
- **Docs** — full `docs/` set (architecture, protocol, security, development,
  releasing, decisions, history).

### Known limitations
- Builds are unsigned (Gatekeeper/SmartScreen prompt on first launch).
- One client at a time; no sliding-window UDP anti-replay yet.

[Unreleased]: https://github.com/phun333/ShareCursor/compare/v0.6.0...HEAD
[0.6.0]: https://github.com/phun333/ShareCursor/compare/v0.1.0...v0.6.0
[0.1.0]: https://github.com/phun333/ShareCursor/releases/tag/v0.1.0
