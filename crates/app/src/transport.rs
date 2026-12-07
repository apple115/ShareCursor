//! Low-latency input transport over UDP.
//!
//! Design goals:
//!  * One dedicated blocking socket per direction — no async scheduler jitter
//!    on the hot path.
//!  * Monotonic sequence numbers so the receiver drops duplicates and late
//!    stragglers instead of blocking (no head-of-line blocking).
//!  * Small packets (postcard-encoded) to minimize serialization + wire time.

use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use sharecursor_protocol::crypto::{Session, TAG_LEN};
use sharecursor_protocol::{InputMsg, InputPacket};

/// Stack buffer capacity for zero-allocation UDP input framing (fits within
/// standard Ethernet MTU of 1500 bytes).
const STACK_FRAME_CAP: usize = 1472;

/// WireGuard-style 64-packet sliding deduplication / anti-replay window.
///
/// Rejects duplicate packets and stale packets older than 64 sequence numbers,
/// while allowing modest Wi-Fi jitter reordering (relative `MouseMove` deltas
/// commute, and `Key`/`MouseButton` events aren't silently lost to 2ms jitter).
#[derive(Default)]
struct ReplayWindow {
    initialized: bool,
    max_seq: u32,
    bitmap: u64,
}

impl ReplayWindow {
    fn accept(&mut self, seq: u32) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.max_seq = seq;
            self.bitmap = 1;
            return true;
        }
        if seq > self.max_seq {
            let shift = seq - self.max_seq;
            self.bitmap = if shift >= 64 {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.max_seq = seq;
            true
        } else {
            let diff = self.max_seq - seq;
            if diff >= 64 {
                return false; // too old (outside window)
            }
            let mask = 1u64 << diff;
            if (self.bitmap & mask) != 0 {
                return false; // duplicate
            }
            self.bitmap |= mask;
            true
        }
    }
}

/// A UDP endpoint for the input channel.
pub struct InputChannel {
    socket: UdpSocket,
    seq: Arc<AtomicU32>,
    /// 64-packet sliding deduplication window for the `Events` stream.
    replay: Arc<Mutex<ReplayWindow>>,
    /// When set, every packet is ChaCha20-Poly1305 sealed. The 32-bit sequence
    /// number travels in the clear as the AEAD nonce counter (and is bound in
    /// as associated data). Immutable after construction so the hot path never
    /// locks.
    cipher: Option<Arc<Session>>,
}

impl InputChannel {
    /// Bind to `bind` and (optionally) connect to `peer` so `send` needs no
    /// per-call address lookup.
    pub fn bind(bind: SocketAddr, peer: Option<SocketAddr>) -> std::io::Result<Self> {
        let socket = UdpSocket::bind(bind)?;
        if let Some(peer) = peer {
            socket.connect(peer)?;
        }
        Ok(Self {
            socket,
            seq: Arc::new(AtomicU32::new(0)),
            replay: Arc::new(Mutex::new(ReplayWindow::default())),
            cipher: None,
        })
    }

    /// Clone into an independent socket handle sharing the same sequence
    /// counters and cipher, so send and receive can run on dedicated threads
    /// without polling timeouts.
    pub fn try_clone(&self) -> std::io::Result<Self> {
        Ok(Self {
            socket: self.socket.try_clone()?,
            seq: self.seq.clone(),
            replay: self.replay.clone(),
            cipher: self.cipher.clone(),
        })
    }

    /// Enable encryption for this endpoint using an established session.
    pub fn with_cipher(mut self, session: Arc<Session>) -> Self {
        self.cipher = Some(session);
        self
    }

    /// Serialize + (optionally) encrypt one packet into a stack buffer with
    /// zero heap allocations, falling back to heap only for oversized batches.
    fn with_framed_packet<F>(&self, seq: u32, msg: InputMsg, send_fn: F) -> anyhow::Result<()>
    where
        F: FnOnce(&[u8]) -> std::io::Result<usize>,
    {
        let pkt = InputPacket { seq, msg };
        let mut stack = [0u8; STACK_FRAME_CAP];

        match &self.cipher {
            Some(session) => {
                let seq_bytes = seq.to_le_bytes();
                stack[..4].copy_from_slice(&seq_bytes);
                let max_pt = STACK_FRAME_CAP - 4 - TAG_LEN;
                if let Ok(encoded) = pkt.encode_into(&mut stack[4..4 + max_pt]) {
                    let pt_len = encoded.len();
                    let ct_len =
                        session.seal_in_place(seq as u64, &seq_bytes, &mut stack[4..], pt_len);
                    send_fn(&stack[..4 + ct_len])?;
                    return Ok(());
                }
                // Oversized batch fallback (rare).
                let body = pkt.encode()?;
                let ct = session.seal(seq as u64, &seq_bytes, &body);
                let mut out = Vec::with_capacity(4 + ct.len());
                out.extend_from_slice(&seq_bytes);
                out.extend_from_slice(&ct);
                send_fn(&out)?;
                Ok(())
            }
            None => {
                if let Ok(encoded) = pkt.encode_into(&mut stack) {
                    let len = encoded.len();
                    send_fn(&stack[..len])?;
                    return Ok(());
                }
                let body = pkt.encode()?;
                send_fn(&body)?;
                Ok(())
            }
        }
    }

    /// Decode wire bytes back into a packet, decrypting in place if needed.
    /// Returns `None` for packets that fail authentication (dropped, loop continues).
    fn deframe_in_place(&self, bytes: &mut [u8]) -> Option<InputPacket> {
        match &self.cipher {
            Some(session) => {
                if bytes.len() < 4 + TAG_LEN {
                    return None;
                }
                let aad = [bytes[0], bytes[1], bytes[2], bytes[3]];
                let seq = u32::from_le_bytes(aad);
                let pt = session
                    .open_in_place(seq as u64, &aad, &mut bytes[4..])
                    .ok()?;
                InputPacket::decode(pt).ok()
            }
            None => InputPacket::decode(bytes).ok(),
        }
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Send a message to the connected peer, assigning the next sequence number.
    pub fn send(&self, msg: InputMsg) -> anyhow::Result<()> {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        self.with_framed_packet(seq, msg, |bytes| self.socket.send(bytes))
    }

    /// Send a message to a specific address (used before a peer is fixed).
    pub fn send_to(&self, msg: InputMsg, addr: SocketAddr) -> anyhow::Result<()> {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        self.with_framed_packet(seq, msg, |bytes| self.socket.send_to(bytes, addr))
    }

    /// Block for the next packet. Returns the decoded packet and its source.
    /// Late stragglers (seq <= last_seen for the *Events* stream) are dropped.
    pub fn recv(&self, buf: &mut [u8]) -> anyhow::Result<Option<(InputPacket, SocketAddr)>> {
        let (n, from) = self.socket.recv_from(buf)?;
        let pkt = match self.deframe_in_place(&mut buf[..n]) {
            Some(p) => p,
            None => return Ok(None), // undecodable or failed authentication
        };

        // Deduplicate & reject stale stragglers on the continuous event stream
        // using a 64-packet sliding window; control and ping/pong always pass.
        if matches!(pkt.msg, InputMsg::Events(_)) && !self.replay.lock().unwrap().accept(pkt.seq) {
            return Ok(None);
        }
        Ok(Some((pkt, from)))
    }

    pub fn set_read_timeout(&self, dur: Option<std::time::Duration>) -> std::io::Result<()> {
        self.socket.set_read_timeout(dur)
    }
}

#[cfg(test)]
mod tests {
    use super::ReplayWindow;

    #[test]
    fn replay_window_allows_reordering_and_rejects_dups_and_stale() {
        let mut w = ReplayWindow::default();
        // First packet at seq 0 is accepted, duplicate seq 0 is rejected.
        assert!(w.accept(0));
        assert!(!w.accept(0));
        // Out-of-order arrivals within 64-packet window are accepted once.
        assert!(w.accept(5));
        assert!(w.accept(3));
        assert!(w.accept(4));
        assert!(!w.accept(3));
        assert!(!w.accept(5));
        // Advance past window size: seq 2 is now stale (70 - 2 = 68 >= 64).
        assert!(w.accept(70));
        assert!(!w.accept(2));
        // seq 7 is still inside window (70 - 7 = 63 < 64).
        assert!(w.accept(7));
        assert!(!w.accept(7));
        // Large forward jump resets window cleanly.
        assert!(w.accept(200));
        assert!(!w.accept(136));
        assert!(w.accept(137));
    }
}
