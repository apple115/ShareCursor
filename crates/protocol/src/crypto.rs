//! Authenticated, encrypted sessions for both channels.
//!
//! Design (WireGuard / Noise-inspired, "very high quality"):
//!  * **Key agreement:** ephemeral X25519 ECDH — fresh keypair per session, so
//!    a compromised session key never exposes past or future traffic
//!    (forward secrecy).
//!  * **Authentication:** a user pre-shared key (PSK / passphrase) is mixed into
//!    the HKDF *salt*. Without the correct PSK both sides derive different keys
//!    and every AEAD open fails — this authenticates peers and stops
//!    man-in-the-middle attacks without needing a PKI. The handshake transcript
//!    (both public keys) is bound into the HKDF `info` so a tampered handshake
//!    yields different keys too.
//!  * **Records:** ChaCha20-Poly1305 AEAD. Each direction gets its own key and
//!    its own monotonic counter → nonce, so nonces never repeat under a key
//!    (the cardinal AEAD rule). ChaCha is fast in software, keeping input lag
//!    negligible even at high polling rates.

use chacha20poly1305::aead::{Aead, AeadInPlace, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce, Tag};
use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey};

/// Length of the Poly1305 authentication tag appended to every ciphertext.
pub const TAG_LEN: usize = 16;

/// Which side of the handshake we are. Decides send/recv key orientation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The peer that initiates the connection (client / `connect`).
    Initiator,
    /// The peer that accepts it (server / `serve`).
    Responder,
}

/// Errors from the crypto layer.
#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("decryption/authentication failed")]
    Decrypt,
    #[error("hkdf expand failed")]
    Kdf,
}

/// An in-progress handshake holding our ephemeral secret.
pub struct Handshake {
    secret: EphemeralSecret,
    public: PublicKey,
}

impl Handshake {
    /// Generate a fresh ephemeral keypair for this session.
    pub fn new() -> Self {
        let secret = EphemeralSecret::random();
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }

    /// Our public key to send to the peer (32 bytes).
    pub fn public_bytes(&self) -> [u8; 32] {
        *self.public.as_bytes()
    }

    /// Derive the 128-byte key material shared by both peers. Consumes `self`
    /// (the ephemeral secret must be used exactly once).
    fn okm(self, peer_public: [u8; 32], psk: &[u8]) -> Result<[u8; 128], CryptoError> {
        let peer = PublicKey::from(peer_public);
        let shared = self.secret.diffie_hellman(&peer);

        // Bind both public keys into the transcript, ordered deterministically
        // so both peers compute the same `info` regardless of role.
        let ours = self.public.to_bytes();
        let theirs = peer_public;
        let (a, b) = if ours <= theirs {
            (ours, theirs)
        } else {
            (theirs, ours)
        };
        let mut info = Vec::with_capacity(8 + 64);
        info.extend_from_slice(b"sc-v1-kd");
        info.extend_from_slice(&a);
        info.extend_from_slice(&b);

        // HKDF-SHA256: salt = PSK (authentication), ikm = ECDH shared secret.
        let hk = Hkdf::<Sha256>::new(Some(psk), shared.as_bytes());
        let mut okm = [0u8; 128];
        hk.expand(&info, &mut okm).map_err(|_| CryptoError::Kdf)?;
        Ok(okm)
    }

    /// Finish the handshake, deriving one [`Session`] (used by the benchmark and
    /// single-channel callers). Consumes `self`.
    pub fn complete(
        self,
        peer_public: [u8; 32],
        psk: &[u8],
        role: Role,
    ) -> Result<Session, CryptoError> {
        let okm = self.okm(peer_public, psk)?;
        Ok(session_from(&okm[0..64], role))
    }

    /// Finish the handshake, deriving **separate** sessions for the input (UDP)
    /// and bulk (TCP) channels so their nonces never collide. Returns
    /// `(input, bulk)`. Consumes `self`.
    pub fn complete_bundle(
        self,
        peer_public: [u8; 32],
        psk: &[u8],
        role: Role,
    ) -> Result<(Session, Session), CryptoError> {
        let okm = self.okm(peer_public, psk)?;
        let input = session_from(&okm[0..64], role);
        let bulk = session_from(&okm[64..128], role);
        Ok((input, bulk))
    }
}

/// Build a directional [`Session`] from a 64-byte key block (i2r||r2i).
fn session_from(block: &[u8], role: Role) -> Session {
    let (k_i2r, k_r2i) = block.split_at(32);
    let (send_key, recv_key) = match role {
        Role::Initiator => (k_i2r, k_r2i),
        Role::Responder => (k_r2i, k_i2r),
    };
    Session {
        send: ChaCha20Poly1305::new(send_key.into()),
        recv: ChaCha20Poly1305::new(recv_key.into()),
    }
}

impl Default for Handshake {
    fn default() -> Self {
        Self::new()
    }
}

/// A directional encrypted session. `Send + Sync` so it can be shared behind an
/// `Arc` across the capture/network threads.
pub struct Session {
    send: ChaCha20Poly1305,
    recv: ChaCha20Poly1305,
}

impl Session {
    /// Encrypt `plaintext` for the peer using `counter` as the nonce source.
    /// The caller guarantees `counter` is unique per direction (e.g. the packet
    /// sequence number or a monotonic message counter).
    pub fn seal(&self, counter: u64, aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
        self.send
            .encrypt(
                &nonce(counter),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .expect("chacha20poly1305 encryption is infallible for valid input")
    }

    /// Decrypt a record produced by the peer at `counter`. Fails if the data was
    /// tampered with, the counter is wrong, or the PSK/handshake did not match.
    pub fn open(
        &self,
        counter: u64,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.recv
            .decrypt(
                &nonce(counter),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| CryptoError::Decrypt)
    }

    /// Zero-allocation in-place encryption on a caller-provided slice.
    /// Encrypts `buf[..msg_len]` in place and writes the 16-byte tag into
    /// `buf[msg_len..msg_len + TAG_LEN]`. Returns `msg_len + TAG_LEN`.
    ///
    /// Panics if `buf.len() < msg_len + TAG_LEN`.
    pub fn seal_in_place(&self, counter: u64, aad: &[u8], buf: &mut [u8], msg_len: usize) -> usize {
        let tag = self
            .send
            .encrypt_in_place_detached(&nonce(counter), aad, &mut buf[..msg_len])
            .expect("chacha20poly1305 encryption is infallible for valid input");
        buf[msg_len..msg_len + TAG_LEN].copy_from_slice(&tag);
        msg_len + TAG_LEN
    }

    /// Zero-allocation in-place decryption on a caller-provided slice containing
    /// `ciphertext || tag`. Returns the decrypted plaintext slice on success.
    pub fn open_in_place<'a>(
        &self,
        counter: u64,
        aad: &[u8],
        buf: &'a mut [u8],
    ) -> Result<&'a [u8], CryptoError> {
        if buf.len() < TAG_LEN {
            return Err(CryptoError::Decrypt);
        }
        let ct_len = buf.len() - TAG_LEN;
        let (ct, tag_bytes) = buf.split_at_mut(ct_len);
        let tag = Tag::from_slice(tag_bytes);
        self.recv
            .decrypt_in_place_detached(&nonce(counter), aad, ct, tag)
            .map_err(|_| CryptoError::Decrypt)?;
        Ok(&*ct)
    }

    /// In-place encryption for a growable `Vec<u8>` where the plaintext lives at
    /// `buf[offset..]`. Encrypts `buf[offset..]` in place and appends the
    /// 16-byte authentication tag.
    pub fn seal_in_place_vec(&self, counter: u64, aad: &[u8], buf: &mut Vec<u8>, offset: usize) {
        let tag = self
            .send
            .encrypt_in_place_detached(&nonce(counter), aad, &mut buf[offset..])
            .expect("chacha20poly1305 encryption is infallible for valid input");
        buf.extend_from_slice(&tag);
    }
}

/// Build a 96-bit nonce from a 64-bit counter (top 4 bytes zero).
fn nonce(counter: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_le_bytes());
    *Nonce::from_slice(&n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn established(psk_a: &[u8], psk_b: &[u8]) -> (Session, Session) {
        let a = Handshake::new();
        let b = Handshake::new();
        let a_pub = a.public_bytes();
        let b_pub = b.public_bytes();
        let sa = a.complete(b_pub, psk_a, Role::Initiator).unwrap();
        let sb = b.complete(a_pub, psk_b, Role::Responder).unwrap();
        (sa, sb)
    }

    #[test]
    fn bundle_channels_use_independent_keys() {
        let psk = b"shared-secret-passphrase";
        let a = Handshake::new();
        let b = Handshake::new();
        let (a_pub, b_pub) = (a.public_bytes(), b.public_bytes());
        let (a_in, a_bulk) = a.complete_bundle(b_pub, psk, Role::Initiator).unwrap();
        let (b_in, b_bulk) = b.complete_bundle(a_pub, psk, Role::Responder).unwrap();
        // Each channel round-trips with its own peer session...
        let ct = a_in.seal(0, b"", b"input");
        assert_eq!(b_in.open(0, b"", &ct).unwrap(), b"input");
        let ct2 = a_bulk.seal(0, b"", b"bulk");
        assert_eq!(b_bulk.open(0, b"", &ct2).unwrap(), b"bulk");
        // ...but a ciphertext from one channel cannot be opened by the other.
        let ct3 = a_in.seal(0, b"", b"x");
        assert!(b_bulk.open(0, b"", &ct3).is_err());
    }

    #[test]
    fn roundtrip_both_directions() {
        let (alice, bob) = established(b"correct horse", b"correct horse");
        // Alice -> Bob
        let ct = alice.seal(1, b"", b"mouse move");
        assert_eq!(bob.open(1, b"", &ct).unwrap(), b"mouse move");
        // Bob -> Alice
        let ct2 = bob.seal(1, b"", b"pong");
        assert_eq!(alice.open(1, b"", &ct2).unwrap(), b"pong");
    }

    #[test]
    fn wrong_psk_cannot_decrypt() {
        let (alice, bob) = established(b"password-A", b"password-B");
        let ct = alice.seal(7, b"", b"secret");
        // Mismatched PSK => different keys => authentication fails.
        assert!(bob.open(7, b"", &ct).is_err());
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let (alice, bob) = established(b"pw", b"pw");
        let mut ct = alice.seal(3, b"", b"click");
        ct[0] ^= 0xff;
        assert!(bob.open(3, b"", &ct).is_err());
    }

    #[test]
    fn wrong_counter_is_rejected() {
        let (alice, bob) = established(b"pw", b"pw");
        let ct = alice.seal(10, b"", b"scroll");
        assert!(bob.open(11, b"", &ct).is_err());
    }

    #[test]
    fn adds_tag_overhead_only() {
        let (alice, _bob) = established(b"pw", b"pw");
        let ct = alice.seal(1, b"", b"1234567890");
        // ChaCha20-Poly1305 adds a fixed 16-byte tag, nothing more.
        assert_eq!(ct.len(), 10 + 16);
    }

    #[test]
    fn in_place_roundtrip_and_tamper_check() {
        let (alice, bob) = established(b"pw", b"pw");
        let mut buf = [0u8; 64];
        let msg = b"zero-alloc mouse move";
        buf[..msg.len()].copy_from_slice(msg);
        let ct_len = alice.seal_in_place(42, b"aad", &mut buf, msg.len());
        assert_eq!(ct_len, msg.len() + TAG_LEN);
        // Must match allocating `seal` byte-for-byte.
        assert_eq!(&buf[..ct_len], alice.seal(42, b"aad", msg).as_slice());

        let pt = bob.open_in_place(42, b"aad", &mut buf[..ct_len]).unwrap();
        assert_eq!(pt, msg);

        // Tampered ciphertext is rejected.
        buf[0] ^= 1;
        assert!(bob.open_in_place(42, b"aad", &mut buf[..ct_len]).is_err());
    }
}
