//! Performance benchmarks for ShareCursor's hot paths.
//!
//! * `sharecursor bench [--count N] [--encrypted]` — loopback UDP Ping/Pong RTT
//!   (machine-readable `METRIC` output).
//! * `sharecursor bench --all` — full A/B benchmark suite measuring:
//!   1. Encrypted UDP loopback RTT
//!   2. Input pump capture-to-peer latency (legacy 1ms-poll + 500µs-sleep vs
//!      event-driven split-thread pump)
//!   3. Packet framing + ChaCha20-Poly1305 AEAD throughput (heap-alloc vs
//!      zero-allocation stack `AeadInPlace`)
//!   4. 4K clipboard image sync over encrypted `BulkConn` (raw RGBA vs fast PNG)
//!   5. Encrypted bulk file transfer throughput (32 MiB end-to-end)

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use sharecursor_protocol::crypto::{Handshake, Role, Session, TAG_LEN};
use sharecursor_protocol::{BulkMsg, ClipboardData, InputEvent, InputMsg, InputPacket};

use crate::bulk::BulkConn;
use crate::filexfer::FileReceiver;
use crate::transport::InputChannel;

fn now_nanos(start: Instant) -> u64 {
    start.elapsed().as_nanos() as u64
}

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
}

fn establish_sessions() -> anyhow::Result<(Arc<Session>, Arc<Session>)> {
    let psk = b"benchmark-preshared-key";
    let a = Handshake::new();
    let b = Handshake::new();
    let (a_pub, b_pub) = (a.public_bytes(), b.public_bytes());
    let sa = a.complete(b_pub, psk, Role::Initiator)?;
    let sb = b.complete(a_pub, psk, Role::Responder)?;
    Ok((Arc::new(sa), Arc::new(sb)))
}

fn percentiles_us(samples_ns: &mut [u64]) -> (f64, f64, f64) {
    samples_ns.sort_unstable();
    let pct = |p: f64| -> f64 {
        let idx = ((samples_ns.len() as f64 - 1.0) * p).round() as usize;
        samples_ns[idx] as f64 / 1000.0
    };
    let mean = samples_ns.iter().sum::<u64>() as f64 / samples_ns.len() as f64 / 1000.0;
    (pct(0.50), pct(0.99), mean)
}

/// Run `count` round trips over loopback and print machine-readable latency
/// statistics as `METRIC` lines.
pub fn run(count: usize, encrypted: bool) -> anyhow::Result<()> {
    let (send_sess, recv_sess) = if encrypted {
        let (sa, sb) = establish_sessions()?;
        (Some(sa), Some(sb))
    } else {
        (None, None)
    };

    // Responder: echoes Ping -> Pong.
    let mut responder = InputChannel::bind(loopback(0), None)?;
    if let Some(s) = recv_sess {
        responder = responder.with_cipher(s);
    }
    let responder_addr = responder.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_r = stop.clone();

    let handle = std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        responder
            .set_read_timeout(Some(Duration::from_millis(200)))
            .ok();
        loop {
            if stop_r.load(Ordering::Relaxed) {
                break;
            }
            if let Ok(Some((pkt, from))) = responder.recv(&mut buf) {
                if let InputMsg::Ping { nonce, echo_nanos } = pkt.msg {
                    let _ = responder.send_to(InputMsg::Pong { nonce, echo_nanos }, from);
                }
            }
        }
    });

    // Sender.
    let mut sender = InputChannel::bind(loopback(0), Some(responder_addr))?;
    if let Some(s) = send_sess {
        sender = sender.with_cipher(s);
    }
    sender.set_read_timeout(Some(Duration::from_millis(200)))?;
    let start = Instant::now();
    let mut buf = [0u8; 2048];

    // Warm up the path (page faults, socket buffers, branch predictors).
    for n in 0..64u64 {
        sender.send(InputMsg::Ping {
            nonce: n,
            echo_nanos: now_nanos(start),
        })?;
        let _ = sender.recv(&mut buf);
    }

    let mut rtts_ns: Vec<u64> = Vec::with_capacity(count);
    let mut lost = 0usize;
    for n in 0..count as u64 {
        let t0 = Instant::now();
        sender.send(InputMsg::Ping {
            nonce: n,
            echo_nanos: now_nanos(start),
        })?;
        match sender.recv(&mut buf) {
            Ok(Some((pkt, _))) => match pkt.msg {
                InputMsg::Pong { .. } => rtts_ns.push(t0.elapsed().as_nanos() as u64),
                _ => lost += 1,
            },
            _ => lost += 1,
        }
    }

    stop.store(true, Ordering::Relaxed);
    handle.join().ok();

    if rtts_ns.is_empty() {
        anyhow::bail!("no round trips completed");
    }
    let (median_us, p99_us, mean_us) = percentiles_us(&mut rtts_ns);
    let owl_us = median_us / 2.0;

    println!(
        "mode={} samples={} lost={}",
        if encrypted { "encrypted" } else { "plain" },
        rtts_ns.len(),
        lost
    );
    println!("METRIC rtt_median_us={median_us:.2}");
    println!("METRIC rtt_p99_us={p99_us:.2}");
    println!("METRIC rtt_mean_us={mean_us:.2}");
    println!("METRIC oneway_us={owl_us:.2}");
    Ok(())
}

/// Run the full benchmark suite comparing legacy vs optimized paths across
/// UDP transport, input pump wakeup latency, AEAD framing, 4K clipboard image
/// transfer, and bulk file streaming.
pub fn run_all(rtt_count: usize) -> anyhow::Result<()> {
    println!("=== 1/5 Encrypted UDP Loopback RTT ===");
    run(rtt_count, true)?;
    println!();

    println!("=== 2/5 Input Pump Capture-to-Peer Latency (Legacy Poll vs Event-Driven) ===");
    bench_input_pump()?;
    println!();

    println!("=== 3/5 Packet Encode + AEAD Framing (Heap-Alloc vs Zero-Alloc In-Place) ===");
    bench_frame_crypto(200_000)?;
    println!();

    println!("=== 4/5 4K Clipboard Image Sync over Encrypted Bulk TCP (Raw RGBA vs Fast PNG) ===");
    bench_clipboard_4k()?;
    println!();

    println!("=== 5/6 Encrypted Bulk File Transfer Throughput (32 MiB) ===");
    bench_bulk_file(32 * 1024 * 1024)?;
    println!();

    println!("=== 6/6 Degraded Network Simulation (Latency / Jitter / Loss / Bulk Contention) ===");
    run_netem()?;
    Ok(())
}

/// Measure capture-to-peer one-way latency for:
///  * Legacy single-threaded loop: `udp.recv(1ms timeout)` → `rx.try_recv()` → `sleep(500µs)`
///  * New event-driven loop: blocks directly on `rx.recv_timeout(250ms)`
fn bench_input_pump() -> anyhow::Result<()> {
    const SAMPLES: usize = 200;

    let measure = |legacy_poll: bool| -> anyhow::Result<(f64, f64, f64, u64)> {
        let (sa, sb) = establish_sessions()?;
        let peer_udp = InputChannel::bind(loopback(0), None)?.with_cipher(sb);
        let peer_addr = peer_udp.local_addr()?;
        peer_udp.set_read_timeout(Some(Duration::from_millis(200)))?;

        let sender_udp = InputChannel::bind(loopback(0), Some(peer_addr))?.with_cipher(sa);
        if legacy_poll {
            sender_udp.set_read_timeout(Some(Duration::from_millis(1)))?;
        }

        let epoch = Instant::now();
        let (tx, rx) = mpsc::channel::<(InputEvent, u64)>();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_pump = stop.clone();
        let stop_recv = stop.clone();
        let wakeups = Arc::new(AtomicU64::new(0));
        let wakeups_p = wakeups.clone();

        // Peer receiver: measures `now - sent_ns` as soon as the UDP packet lands.
        let recv_handle = std::thread::spawn(move || -> Vec<u64> {
            let mut buf = [0u8; 2048];
            let mut lats = Vec::with_capacity(SAMPLES);
            while !stop_recv.load(Ordering::Relaxed) && lats.len() < SAMPLES {
                if let Ok(Some((pkt, _))) = peer_udp.recv(&mut buf) {
                    if let InputMsg::Ping { echo_nanos, .. } = pkt.msg {
                        let now = now_nanos(epoch);
                        lats.push(now.saturating_sub(echo_nanos));
                    }
                }
            }
            lats
        });

        // Sender pump under test.
        let pump_handle = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while !stop_pump.load(Ordering::Relaxed) {
                wakeups_p.fetch_add(1, Ordering::Relaxed);
                if legacy_poll {
                    let _ = sender_udp.recv(&mut buf);
                    let mut sent_any = false;
                    while let Ok((_, ts)) = rx.try_recv() {
                        let _ = sender_udp.send(InputMsg::Ping {
                            nonce: 1,
                            echo_nanos: ts,
                        });
                        sent_any = true;
                    }
                    if !sent_any {
                        std::thread::sleep(Duration::from_micros(500));
                    }
                } else {
                    match rx.recv_timeout(Duration::from_millis(250)) {
                        Ok((_, ts)) => {
                            let _ = sender_udp.send(InputMsg::Ping {
                                nonce: 1,
                                echo_nanos: ts,
                            });
                            while let Ok((_, ts2)) = rx.try_recv() {
                                let _ = sender_udp.send(InputMsg::Ping {
                                    nonce: 1,
                                    echo_nanos: ts2,
                                });
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
            }
        });

        // Fire simulated mouse events every 2ms (realistic interactive bursts).
        for _ in 0..SAMPLES {
            let ts = now_nanos(epoch);
            tx.send((InputEvent::MouseMove { dx: 1, dy: 0 }, ts))?;
            std::thread::sleep(Duration::from_millis(2));
        }

        // Wait briefly for last packet, then measure 250ms of pure idle wakeups.
        std::thread::sleep(Duration::from_millis(20));
        let w0 = wakeups.load(Ordering::Relaxed);
        std::thread::sleep(Duration::from_millis(250));
        let idle_hz = (wakeups.load(Ordering::Relaxed) - w0) * 4;

        stop.store(true, Ordering::Relaxed);
        drop(tx);
        pump_handle.join().ok();
        let mut lats = recv_handle.join().unwrap_or_default();
        if lats.is_empty() {
            anyhow::bail!("no input pump samples received");
        }
        let (med, p99, mean) = percentiles_us(&mut lats);
        Ok((med, p99, mean, idle_hz))
    };

    let (old_med, old_p99, old_mean, old_idle) = measure(true)?;
    let (new_med, new_p99, new_mean, new_idle) = measure(false)?;
    let speedup = old_med / new_med.max(0.01);

    println!("legacy_poll:  median={old_med:.1}µs  p99={old_p99:.1}µs  mean={old_mean:.1}µs  idle_wakeups≈{old_idle}/s");
    println!("event_driven: median={new_med:.1}µs  p99={new_p99:.1}µs  mean={new_mean:.1}µs  idle_wakeups≈{new_idle}/s");
    println!("METRIC pump_legacy_median_us={old_med:.2}");
    println!("METRIC pump_event_median_us={new_med:.2}");
    println!("METRIC pump_latency_speedup={speedup:.1}x");
    Ok(())
}

/// Compare heap-allocating `encode + seal + open + decode` against zero-alloc
/// stack `encode_into + seal_in_place + open_in_place + decode`.
fn bench_frame_crypto(iters: usize) -> anyhow::Result<()> {
    let (alice, bob) = establish_sessions()?;
    let pkt = InputPacket {
        seq: 1,
        msg: InputMsg::Events(vec![InputEvent::MouseMove { dx: 4, dy: -3 }]),
    };

    // Legacy: 3 Vec allocs on send + 1 Vec alloc on recv.
    let t0 = Instant::now();
    let mut sink: usize = 0;
    for i in 0..iters as u64 {
        let seq = i as u32;
        let seq_bytes = seq.to_le_bytes();
        let body = pkt.encode()?;
        let ct = alice.seal(i, &seq_bytes, &body);
        let mut wire = Vec::with_capacity(4 + ct.len());
        wire.extend_from_slice(&seq_bytes);
        wire.extend_from_slice(&ct);
        let pt = bob.open(i, &wire[..4], &wire[4..])?;
        let dec = InputPacket::decode(&pt)?;
        sink = sink.wrapping_add(dec.seq as usize);
    }
    let old_ns = t0.elapsed().as_nanos() as f64 / iters as f64;

    // Optimized: 0 Vec allocs for framing + AEAD.
    let t1 = Instant::now();
    let mut stack = [0u8; 256];
    for i in 0..iters as u64 {
        let seq = i as u32;
        let seq_bytes = seq.to_le_bytes();
        stack[..4].copy_from_slice(&seq_bytes);
        let pt_len = pkt.encode_into(&mut stack[4..256 - TAG_LEN])?.len();
        let ct_len = alice.seal_in_place(i, &seq_bytes, &mut stack[4..], pt_len);
        let aad = [stack[0], stack[1], stack[2], stack[3]];
        let pt = bob.open_in_place(i, &aad, &mut stack[4..4 + ct_len])?;
        let dec = InputPacket::decode(pt)?;
        sink = sink.wrapping_add(dec.seq as usize);
    }
    let new_ns = t1.elapsed().as_nanos() as f64 / iters as f64;
    std::hint::black_box(sink);

    let speedup = old_ns / new_ns.max(0.1);
    println!(
        "heap_alloc: {old_ns:.1} ns/pkt ({:.2}M pkt/s)",
        1000.0 / old_ns
    );
    println!(
        "zero_alloc: {new_ns:.1} ns/pkt ({:.2}M pkt/s)",
        1000.0 / new_ns
    );
    println!("METRIC crypto_heap_ns={old_ns:.1}");
    println!("METRIC crypto_zero_alloc_ns={new_ns:.1}");
    println!("METRIC crypto_speedup={speedup:.2}x");
    Ok(())
}

/// Compare transferring a synthetic 4K desktop screenshot (3840x2160) over an
/// encrypted `BulkConn`: raw RGBA (~33.1 MiB) vs fast-PNG `EncodedImage`.
fn bench_clipboard_4k() -> anyhow::Result<()> {
    let (w, h) = (3840u32, 2160u32);
    // Synthetic desktop-like RGBA image (smooth gradient + UI window panels).
    let mut rgba = vec![0u8; (w * h * 4) as usize];
    for y in 0..h {
        let row = (y * w * 4) as usize;
        let bg_b = (40 + (y * 60 / h)) as u8;
        for x in 0..w {
            let idx = row + (x * 4) as usize;
            let in_window = (300..3500).contains(&x) && (180..1980).contains(&y);
            if in_window {
                let stripe = if (y / 28) % 2 == 0 { 245 } else { 238 };
                rgba[idx] = stripe;
                rgba[idx + 1] = stripe;
                rgba[idx + 2] = stripe;
                rgba[idx + 3] = 255;
            } else {
                rgba[idx] = 28;
                rgba[idx + 1] = 36;
                rgba[idx + 2] = bg_b;
                rgba[idx + 3] = 255;
            }
        }
    }
    let raw_bytes = rgba.len();

    let send_msg = |msg: BulkMsg| -> anyhow::Result<Duration> {
        let listener = TcpListener::bind(loopback(0))?;
        let addr = listener.local_addr()?;
        let psk = b"benchmark-preshared-key";
        let server = std::thread::spawn(move || -> anyhow::Result<()> {
            let (stream, _) = listener.accept()?;
            let (mut conn, _) = BulkConn::handshake(stream, psk, Role::Responder)?;
            let _ = conn.recv()?;
            Ok(())
        });
        let (mut client, _) = BulkConn::handshake(TcpStream::connect(addr)?, psk, Role::Initiator)?;
        let t0 = Instant::now();
        client.send(&msg)?;
        server.join().unwrap()?;
        Ok(t0.elapsed())
    };

    let raw_dur = send_msg(BulkMsg::Clipboard(ClipboardData::Image {
        width: w,
        height: h,
        rgba: rgba.clone(),
    }))?;

    #[cfg(feature = "native")]
    {
        use image::codecs::png::{CompressionType, FilterType, PngEncoder};
        use image::ImageEncoder;
        let t_enc = Instant::now();
        let mut png = Vec::with_capacity(256 * 1024);
        PngEncoder::new_with_quality(&mut png, CompressionType::Fast, FilterType::Sub)
            .write_image(&rgba, w, h, image::ExtendedColorType::Rgba8)?;
        let enc_ms = t_enc.elapsed().as_secs_f64() * 1000.0;
        let png_bytes = png.len();
        let png_dur = send_msg(BulkMsg::Clipboard(ClipboardData::EncodedImage {
            format: sharecursor_protocol::ImageFormat::Png,
            bytes: png,
        }))?;
        let raw_ms = raw_dur.as_secs_f64() * 1000.0;
        let png_ms = png_dur.as_secs_f64() * 1000.0;
        let size_ratio = raw_bytes as f64 / png_bytes.max(1) as f64;
        let tx_speedup = raw_ms / png_ms.max(0.01);
        println!(
            "raw_rgba:    {:.2} MiB  transfer={raw_ms:.2} ms",
            raw_bytes as f64 / (1024.0 * 1024.0)
        );
        println!(
            "encoded_png: {:.2} KiB  transfer={png_ms:.2} ms  (fast-png encode={enc_ms:.2} ms)",
            png_bytes as f64 / 1024.0
        );
        println!("METRIC clip4k_size_reduction={size_ratio:.1}x");
        println!("METRIC clip4k_transfer_speedup={tx_speedup:.1}x");
        println!("METRIC clip4k_raw_ms={raw_ms:.2}");
        println!("METRIC clip4k_png_ms={png_ms:.2}");
    }
    #[cfg(not(feature = "native"))]
    {
        println!(
            "raw_rgba: {:.2} MiB  transfer={:.2} ms (build with `--features native` for PNG comparison)",
            raw_bytes as f64 / (1024.0 * 1024.0),
            raw_dur.as_secs_f64() * 1000.0
        );
    }
    Ok(())
}

/// Measure end-to-end encrypted bulk file transfer throughput over loopback TCP.
fn bench_bulk_file(size_bytes: usize) -> anyhow::Result<()> {
    let tmp = std::env::temp_dir().join("sharecursor_bench_file");
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp)?;
    let src = tmp.join("payload.bin");
    let recv_dir = tmp.join("recv");
    let payload: Vec<u8> = (0..size_bytes)
        .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
        .collect();
    std::fs::write(&src, &payload)?;

    let listener = TcpListener::bind(loopback(0))?;
    let addr = listener.local_addr()?;
    let psk = b"benchmark-preshared-key";
    let recv_dir_t = recv_dir.clone();
    let server = std::thread::spawn(move || -> anyhow::Result<()> {
        let (stream, _) = listener.accept()?;
        let (mut conn, _) = BulkConn::handshake(stream, psk, Role::Responder)?;
        let mut rx = FileReceiver::new(recv_dir_t);
        loop {
            let msg = conn.recv()?;
            if rx.handle_with_path(&msg)?.is_some() {
                break;
            }
        }
        Ok(())
    });

    let (mut client, _) = BulkConn::handshake(TcpStream::connect(addr)?, psk, Role::Initiator)?;
    let (tx, rx) = mpsc::sync_channel::<BulkMsg>(16);
    let writer = std::thread::spawn(move || -> anyhow::Result<()> {
        while let Ok(msg) = rx.recv() {
            client.send(&msg)?;
        }
        Ok(())
    });

    let t0 = Instant::now();
    crate::filexfer::stream_file(&src, &tx)?;
    drop(tx);
    writer.join().unwrap()?;
    server.join().unwrap()?;
    let elapsed = t0.elapsed();

    let mb = size_bytes as f64 / (1024.0 * 1024.0);
    let mbps = mb / elapsed.as_secs_f64();
    println!(
        "size={mb:.1} MiB  elapsed={:.2} ms  throughput={mbps:.1} MiB/s (encrypted TCP + disk)",
        elapsed.as_secs_f64() * 1000.0
    );
    println!("METRIC bulk_file_mib_per_s={mbps:.1}");

    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}

/// Network impairment profile for `sharecursor bench --netem`.
struct NetemProfile {
    name: &'static str,
    base_delay_ms: f64,
    jitter_ms: f64,
    loss_pct: f64,
    concurrent_bulk: bool,
}

/// Fast deterministic xorshift64 PRNG for reproducible jitter/loss injection.
struct FastRng(u64);

impl FastRng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    /// Uniform float in `[0.0, 1.0)`.
    fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / ((1u64 << 53) as f64)
    }
}

/// Run the degraded-network benchmark suite across 5 realistic LAN/Wi-Fi/VPN
/// impairment profiles using an in-process UDP fault-injection proxy (no root
/// or OS `tc`/`pfctl` required).
pub fn run_netem() -> anyhow::Result<()> {
    let profiles = [
        NetemProfile {
            name: "lan_clean",
            base_delay_ms: 0.0,
            jitter_ms: 0.0,
            loss_pct: 0.0,
            concurrent_bulk: false,
        },
        NetemProfile {
            name: "wifi_good",
            base_delay_ms: 2.0,
            jitter_ms: 3.0,
            loss_pct: 0.5,
            concurrent_bulk: false,
        },
        NetemProfile {
            name: "wifi_bad_jitter",
            base_delay_ms: 8.0,
            jitter_ms: 15.0,
            loss_pct: 2.0,
            concurrent_bulk: false,
        },
        NetemProfile {
            name: "vpn_high_latency",
            base_delay_ms: 30.0,
            jitter_ms: 10.0,
            loss_pct: 1.0,
            concurrent_bulk: false,
        },
        NetemProfile {
            name: "bulk_contention",
            base_delay_ms: 0.0,
            jitter_ms: 0.0,
            loss_pct: 0.0,
            concurrent_bulk: true,
        },
    ];

    println!(
        "{:<18} {:>9} {:>9} {:>9} {:>9} {:>9} {:>8} {:>10} {:>8}",
        "profile",
        "p50(ms)",
        "p95(ms)",
        "p99(ms)",
        "max(ms)",
        "jit(ms)",
        "deliv%",
        "reorder_dp",
        ">16.7ms"
    );
    for p in &profiles {
        run_netem_profile(p)?;
    }
    Ok(())
}

fn run_netem_profile(p: &NetemProfile) -> anyhow::Result<()> {
    const SAMPLES: usize = 200;
    const SEND_INTERVAL: Duration = Duration::from_millis(2); // 500 Hz input stream

    let (sa, sb) = establish_sessions()?;
    let receiver = InputChannel::bind(loopback(0), None)?.with_cipher(sb);
    let recv_addr = receiver.local_addr()?;
    receiver.set_read_timeout(Some(Duration::from_millis(120)))?;

    // In-process UDP impairment proxy between sender and receiver.
    let proxy_sock = UdpSocket::bind(loopback(0))?;
    let proxy_addr = proxy_sock.local_addr()?;
    proxy_sock.set_nonblocking(true)?;

    let sender = InputChannel::bind(loopback(0), Some(proxy_addr))?.with_cipher(sa);

    let stop = Arc::new(AtomicBool::new(false));
    let stop_proxy = stop.clone();
    let stop_recv = stop.clone();
    let stop_bulk = stop.clone();
    let net_dropped = Arc::new(AtomicU64::new(0));
    let net_dropped_p = net_dropped.clone();

    let base_delay_ms = p.base_delay_ms;
    let jitter_ms = p.jitter_ms;
    let loss_pct = p.loss_pct;

    // Optional background 32 MiB encrypted Bulk TCP load to test bufferbloat/contention.
    let bulk_handle = if p.concurrent_bulk {
        let listener = TcpListener::bind(loopback(0))?;
        let baddr = listener.local_addr()?;
        let psk = b"benchmark-preshared-key";
        let srv = std::thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                if let Ok((mut conn, _)) = BulkConn::handshake(stream, psk, Role::Responder) {
                    while !stop_bulk.load(Ordering::Relaxed) {
                        if conn.recv().is_err() {
                            break;
                        }
                    }
                }
            }
        });
        let stop_b2 = stop.clone();
        let cli = std::thread::spawn(move || {
            if let Ok(stream) = TcpStream::connect(baddr) {
                if let Ok((mut conn, _)) = BulkConn::handshake(stream, psk, Role::Initiator) {
                    let chunk = vec![0xABu8; 256 * 1024];
                    let mut off = 0u64;
                    while !stop_b2.load(Ordering::Relaxed) {
                        if conn
                            .send(&BulkMsg::FileChunk {
                                id: 1,
                                offset: off,
                                data: chunk.clone(),
                            })
                            .is_err()
                        {
                            break;
                        }
                        off += chunk.len() as u64;
                    }
                }
            }
        });
        Some((srv, cli))
    } else {
        None
    };

    // Impairment proxy thread: receives raw encrypted UDP datagrams, drops
    // `loss_pct`% of them, delays the rest by `max(0, base + U(-jitter, +jitter))`
    // (producing genuine out-of-order arrivals when jitter > send interval).
    let proxy_handle = std::thread::spawn(move || {
        let mut rng = FastRng(0x5A17_C0DE_1234_5678);
        let mut queue: BinaryHeap<Reverse<(Instant, u64, Vec<u8>)>> = BinaryHeap::new();
        let mut buf = [0u8; 2048];
        let mut id = 0u64;
        loop {
            // Drain all currently available incoming packets without blocking.
            let mut did_work = false;
            while let Ok(n) = proxy_sock.recv(&mut buf) {
                did_work = true;
                if loss_pct > 0.0 && rng.next_f64() * 100.0 < loss_pct {
                    net_dropped_p.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                if base_delay_ms == 0.0 && jitter_ms == 0.0 {
                    let _ = proxy_sock.send_to(&buf[..n], recv_addr);
                } else {
                    let j = (rng.next_f64() * 2.0 - 1.0) * jitter_ms;
                    let delay_ms = (base_delay_ms + j).max(0.0);
                    let release_at =
                        Instant::now() + Duration::from_nanos((delay_ms * 1_000_000.0) as u64);
                    id += 1;
                    queue.push(Reverse((release_at, id, buf[..n].to_vec())));
                }
            }

            // Release all packets whose scheduled delivery time has arrived.
            let now = Instant::now();
            while let Some(Reverse((due, _, _))) = queue.peek() {
                if *due <= now {
                    let Reverse((_, _, pkt)) = queue.pop().unwrap();
                    let _ = proxy_sock.send_to(&pkt, recv_addr);
                    did_work = true;
                } else {
                    break;
                }
            }

            if stop_proxy.load(Ordering::Relaxed) && queue.is_empty() {
                break;
            }
            if !did_work {
                std::thread::sleep(Duration::from_micros(200));
            }
        }
    });

    let epoch = Instant::now();
    // Receiver thread: exercises the real `InputChannel::recv` + `last_seen`
    // straggler filter on `InputMsg::Events`.
    let recv_handle = std::thread::spawn(move || -> (Vec<u64>, f64) {
        let mut buf = [0u8; 2048];
        let mut lats = Vec::with_capacity(SAMPLES);
        let mut prev_transit_us: Option<f64> = None;
        let mut jitter_us: f64 = 0.0;
        while !stop_recv.load(Ordering::Relaxed) {
            if let Ok(Some((pkt, _))) = receiver.recv(&mut buf) {
                if let InputMsg::Events(evs) = pkt.msg {
                    if let Some(InputEvent::MouseMove { dx, dy }) = evs.first() {
                        let sent_ns = (((*dx as u32) as u64) << 32) | ((*dy as u32) as u64);
                        let lat_ns = now_nanos(epoch).saturating_sub(sent_ns);
                        lats.push(lat_ns);
                        let transit_us = lat_ns as f64 / 1000.0;
                        if let Some(prev) = prev_transit_us {
                            let d = (transit_us - prev).abs();
                            jitter_us += (d - jitter_us) / 16.0; // RFC 3550
                        }
                        prev_transit_us = Some(transit_us);
                    }
                }
            }
        }
        (lats, jitter_us)
    });

    // Send 200 encrypted `InputMsg::Events` packets at 500 Hz.
    for _ in 0..SAMPLES {
        let ts = now_nanos(epoch);
        let dx = (ts >> 32) as u32 as i32;
        let dy = (ts & 0xFFFF_FFFF) as u32 as i32;
        sender.send(InputMsg::Events(vec![InputEvent::MouseMove { dx, dy }]))?;
        std::thread::sleep(SEND_INTERVAL);
    }

    // Drain window proportional to max possible delay.
    let drain_ms = ((p.base_delay_ms + p.jitter_ms) * 2.0).max(40.0) as u64;
    std::thread::sleep(Duration::from_millis(drain_ms));

    stop.store(true, Ordering::Relaxed);
    proxy_handle.join().ok();
    let (mut lats, jitter_us) = recv_handle.join().unwrap_or_default();
    if let Some((srv, cli)) = bulk_handle {
        cli.join().ok();
        srv.join().ok();
    }

    let delivered = lats.len();
    let dropped_net = net_dropped.load(Ordering::Relaxed) as usize;
    let reordered_dropped = SAMPLES.saturating_sub(delivered + dropped_net);
    let deliv_pct = (delivered as f64 / SAMPLES as f64) * 100.0;

    if lats.is_empty() {
        println!("{:<18} NO PACKETS DELIVERED", p.name);
        return Ok(());
    }
    lats.sort_unstable();
    let pct_ms = |q: f64| -> f64 {
        let idx = ((lats.len() as f64 - 1.0) * q).round() as usize;
        lats[idx] as f64 / 1_000_000.0
    };
    let p50 = pct_ms(0.50);
    let p95 = pct_ms(0.95);
    let p99 = pct_ms(0.99);
    let max_ms = *lats.last().unwrap() as f64 / 1_000_000.0;
    let jit_ms = jitter_us / 1000.0;
    let over_16ms =
        (lats.iter().filter(|&&ns| ns > 16_700_000).count() as f64 / lats.len() as f64) * 100.0;

    println!(
        "{:<18} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>7.1}% {:>10} {:>7.1}%",
        p.name, p50, p95, p99, max_ms, jit_ms, deliv_pct, reordered_dropped, over_16ms
    );
    println!(
        "METRIC netem_{}_p50_ms={p50:.2} p99_ms={p99:.2} jitter_ms={jit_ms:.2} delivered_pct={deliv_pct:.1} reordered_dropped={reordered_dropped}",
        p.name
    );
    Ok(())
}
