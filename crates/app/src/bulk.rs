//! Reliable "bulk" channel (TCP) for clipboard sync and file transfer.
//!
//! Frames are length-prefixed: `u32` big-endian byte count followed by the
//! postcard-encoded [`BulkMsg`]. Ordering and delivery matter here more than
//! microseconds, so TCP is the right tool (unlike the input path).

use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;

use sharecursor_protocol::crypto::{Handshake, Role, Session};
use sharecursor_protocol::BulkMsg;

/// Max frame size we will accept, to avoid unbounded allocations from a peer.
const MAX_FRAME: u32 = 64 * 1024 * 1024; // 64 MiB

/// Keep reusable frame buffers capped at 2 MiB between messages so a one-off
/// huge screenshot doesn't hold 50 MiB of RSS forever.
const RETAIN_BUF_CAP: usize = 2 * 1024 * 1024;

/// A framed connection over a TCP stream, optionally ChaCha20-Poly1305 sealed.
///
/// When encrypted, the counter used for each record's nonce is *implicit*: TCP
/// delivers frames in order, so both peers keep in-sync send/recv counters and
/// never need to transmit them. A reader handle only advances `recv_ctr`; a
/// writer handle only advances `send_ctr`.
pub struct BulkConn {
    stream: TcpStream,
    cipher: Option<Arc<Session>>,
    send_ctr: u64,
    recv_ctr: u64,
    send_buf: Vec<u8>,
    recv_buf: Vec<u8>,
}

impl BulkConn {
    pub fn new(stream: TcpStream) -> std::io::Result<Self> {
        stream.set_nodelay(true)?; // clipboard/file latency: don't Nagle-buffer
        Ok(Self {
            stream,
            cipher: None,
            send_ctr: 0,
            recv_ctr: 0,
            send_buf: Vec::new(),
            recv_buf: Vec::new(),
        })
    }

    /// Perform an X25519 + PSK handshake over the raw stream, returning an
    /// encrypted bulk connection plus the derived **input-channel** session for
    /// the UDP path. `role` must be [`Role::Initiator`] on the connecting side
    /// and [`Role::Responder`] on the accepting side.
    pub fn handshake(stream: TcpStream, psk: &[u8], role: Role) -> anyhow::Result<(Self, Session)> {
        stream.set_nodelay(true)?;
        let mut stream = stream;
        let hs = Handshake::new();
        let ours = hs.public_bytes();
        // Exchange 32-byte public keys in the clear (safe for ECDH).
        stream.write_all(&ours)?;
        stream.flush()?;
        let mut theirs = [0u8; 32];
        stream.read_exact(&mut theirs)?;
        let (input, bulk) = hs
            .complete_bundle(theirs, psk, role)
            .map_err(|e| anyhow::anyhow!("handshake failed: {e}"))?;
        let conn = Self {
            stream,
            cipher: Some(Arc::new(bulk)),
            send_ctr: 0,
            recv_ctr: 0,
            send_buf: Vec::new(),
            recv_buf: Vec::new(),
        };
        Ok((conn, input))
    }

    /// Clone into an independent handle sharing the same cipher. Counters reset
    /// to 0: the clone is used for a single direction (all reads *or* all
    /// writes), matching the peer's counter for that direction.
    pub fn try_clone(&self) -> std::io::Result<Self> {
        Ok(Self {
            stream: self.stream.try_clone()?,
            cipher: self.cipher.clone(),
            send_ctr: 0,
            recv_ctr: 0,
            send_buf: Vec::new(),
            recv_buf: Vec::new(),
        })
    }

    /// Shut down the underlying TCP stream so any blocked reader/writer exits.
    #[allow(dead_code)]
    pub fn shutdown(&self) {
        let _ = self.stream.shutdown(Shutdown::Both);
    }

    pub fn send(&mut self, msg: &BulkMsg) -> anyhow::Result<()> {
        // Frame directly into reusable `send_buf`: [4B big-endian len | payload],
        // encrypting in place and issuing a single `write_all` so TCP_NODELAY
        // never splits the 4-byte length prefix into its own packet.
        self.send_buf.clear();
        self.send_buf.extend_from_slice(&[0u8; 4]);
        msg.encode_into_vec(&mut self.send_buf)?;
        if let Some(session) = &self.cipher {
            session.seal_in_place_vec(self.send_ctr, &[], &mut self.send_buf, 4);
            self.send_ctr += 1;
        }
        let payload_len = (self.send_buf.len() - 4) as u32;
        self.send_buf[..4].copy_from_slice(&payload_len.to_be_bytes());
        self.stream.write_all(&self.send_buf)?;
        if self.send_buf.capacity() > RETAIN_BUF_CAP {
            self.send_buf = Vec::new();
        }
        Ok(())
    }

    pub fn recv(&mut self) -> anyhow::Result<BulkMsg> {
        let mut len_buf = [0u8; 4];
        self.stream.read_exact(&mut len_buf)?;
        let len = u32::from_be_bytes(len_buf);
        if len > MAX_FRAME {
            anyhow::bail!("bulk frame too large: {len} bytes");
        }
        self.recv_buf.resize(len as usize, 0);
        self.stream.read_exact(&mut self.recv_buf)?;
        let msg = match &self.cipher {
            Some(session) => {
                let pt = session
                    .open_in_place(self.recv_ctr, &[], &mut self.recv_buf)
                    .map_err(|e| anyhow::anyhow!("bulk decrypt failed: {e}"))?;
                self.recv_ctr += 1;
                BulkMsg::decode(pt)?
            }
            None => BulkMsg::decode(&self.recv_buf)?,
        };
        if self.recv_buf.capacity() > RETAIN_BUF_CAP {
            self.recv_buf = Vec::new();
        }
        Ok(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sharecursor_protocol::ClipboardData;
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn bulk_frames_roundtrip_over_tcp() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut conn = BulkConn::new(stream).unwrap();
            // Echo back three framed messages.
            for _ in 0..3 {
                let msg = conn.recv().unwrap();
                conn.send(&msg).unwrap();
            }
        });

        let mut client = BulkConn::new(TcpStream::connect(addr).unwrap()).unwrap();
        let msgs = vec![
            BulkMsg::Clipboard(ClipboardData::Text("hello world".into())),
            BulkMsg::Heartbeat,
            BulkMsg::FileBegin {
                id: 7,
                name: "a.txt".into(),
                size: 12,
            },
        ];
        for m in &msgs {
            client.send(m).unwrap();
            assert_eq!(&client.recv().unwrap(), m);
        }
        server.join().unwrap();
    }

    #[test]
    fn encrypted_handshake_and_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let psk = b"a-sufficiently-long-passphrase";

        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let (mut conn, _input) = BulkConn::handshake(stream, psk, Role::Responder).unwrap();
            for _ in 0..3 {
                let msg = conn.recv().unwrap();
                conn.send(&msg).unwrap();
            }
        });

        let (mut client, _input) =
            BulkConn::handshake(TcpStream::connect(addr).unwrap(), psk, Role::Initiator).unwrap();
        let msgs = vec![
            BulkMsg::Clipboard(ClipboardData::Text("encrypted!".into())),
            BulkMsg::Heartbeat,
            BulkMsg::FileChunk {
                id: 1,
                offset: 0,
                data: vec![1, 2, 3, 4],
            },
        ];
        for m in &msgs {
            client.send(m).unwrap();
            assert_eq!(&client.recv().unwrap(), m);
        }
        server.join().unwrap();
    }
}
