//! Session information and state management.

use std::time::Instant;

use yggdrasil_crypto::box_crypto::{self, BoxPriv, BoxPub, BoxShared};
use yggdrasil_types::PublicKey;
use yggdrasil_wire::{chop_varint, encode_varint};

use crate::{
    SESSION_TRAFFIC_OVERHEAD, SESSION_TRAFFIC_OVERHEAD_MIN, SessionAck, SessionBuffer, SessionInit,
    SessionType,
};

/// Information about an active session.
#[derive(Debug)]
pub struct SessionInfo {
    /// Remote ed25519 public key.
    pub ed: PublicKey,
    /// Remote sequence number.
    pub seq: u64,
    /// Remote key sequence (for rotation).
    pub remote_key_seq: u64,
    /// Current remote box key.
    pub current: BoxPub,
    /// Next remote box key.
    pub next: BoxPub,
    /// Local key sequence.
    pub local_key_seq: u64,
    /// Receive private key.
    pub recv_priv: BoxPriv,
    /// Receive public key.
    pub recv_pub: BoxPub,
    /// Precomputed receive shared secret.
    pub recv_shared: BoxShared,
    /// Receive nonce.
    pub recv_nonce: u64,
    /// Send private key (becomes recv on ratchet).
    pub send_priv: BoxPriv,
    /// Send public key.
    pub send_pub: BoxPub,
    /// Precomputed send shared secret.
    pub send_shared: BoxShared,
    /// Send nonce.
    pub send_nonce: u64,
    /// Next private key (becomes send on ratchet).
    pub next_priv: BoxPriv,
    /// Next public key.
    pub next_pub: BoxPub,
    /// Session creation time.
    pub since: Instant,
    /// Last key rotation time.
    pub rotated: Option<Instant>,
    /// Bytes received.
    pub rx: u64,
    /// Bytes transmitted.
    pub tx: u64,
    /// Next send shared secret.
    pub next_send_shared: BoxShared,
    /// Next send nonce.
    pub next_send_nonce: u64,
    /// Next receive shared secret.
    pub next_recv_shared: BoxShared,
    /// Next receive nonce.
    pub next_recv_nonce: u64,
    /// Last activity time (for timeout).
    pub last_activity: Instant,
}

impl SessionInfo {
    /// Create a new session.
    pub fn new(ed: PublicKey, current: BoxPub, next: BoxPub, seq: u64) -> Self {
        Self::with_buffer(ed, current, next, seq, None)
    }

    // A buffered Init has already published two local keys. Install their
    // matching private keys before deriving any shared secrets.
    pub(crate) fn with_buffer(
        ed: PublicKey,
        current: BoxPub,
        next: BoxPub,
        seq: u64,
        buffer: Option<&SessionBuffer>,
    ) -> Self {
        let (recv_pub, recv_priv) = box_crypto::generate_keypair();
        let ((send_pub, send_priv), (next_pub, next_priv)) = match buffer {
            Some(buf) => (
                (buf.init.current, buf.current_priv.clone()),
                (buf.init.next, buf.next_priv.clone()),
            ),
            None => (
                box_crypto::generate_keypair(),
                box_crypto::generate_keypair(),
            ),
        };

        let mut info = Self {
            ed,
            seq: seq.wrapping_sub(1), // So first update works
            remote_key_seq: 0,
            current,
            next,
            local_key_seq: 0,
            recv_priv,
            recv_pub,
            recv_shared: BoxShared::default(),
            recv_nonce: 0,
            send_priv,
            send_pub,
            send_shared: BoxShared::default(),
            send_nonce: 0,
            next_priv,
            next_pub,
            since: Instant::now(),
            rotated: None,
            rx: 0,
            tx: 0,
            next_send_shared: BoxShared::default(),
            next_send_nonce: 0,
            next_recv_shared: BoxShared::default(),
            next_recv_nonce: 0,
            last_activity: Instant::now(),
        };
        info.fix_shared(0, 0);
        info
    }

    /// Fix/update shared secrets after key changes.
    pub fn fix_shared(&mut self, recv_nonce: u64, send_nonce: u64) {
        self.recv_shared = box_crypto::precompute(&self.current, &self.recv_priv);
        self.send_shared = box_crypto::precompute(&self.current, &self.send_priv);
        self.next_send_shared = box_crypto::precompute(&self.next, &self.send_priv);
        self.next_recv_shared = box_crypto::precompute(&self.next, &self.recv_priv);
        self.next_send_nonce = 0;
        self.next_recv_nonce = 0;
        self.recv_nonce = recv_nonce;
        self.send_nonce = send_nonce;

        tracing::info!(
            remote_ed = %hex::encode(self.ed.as_bytes()),
            recv_nonce = recv_nonce,
            send_nonce = send_nonce,
            local_key_seq = self.local_key_seq,
            remote_key_seq = self.remote_key_seq,
            "Session: Shared secrets established"
        );
    }

    /// Reset the activity timer.
    pub fn reset_timer(&mut self) {
        self.last_activity = Instant::now();
    }

    /// Handle a session init message.
    pub fn handle_init(&mut self, init: &SessionInit) -> bool {
        if init.seq <= self.seq {
            return false;
        }
        self.handle_update(init);
        true
    }

    /// Handle a session ack message.
    pub fn handle_ack(&mut self, ack: &SessionAck) -> bool {
        self.handle_init(&ack.inner)
    }

    fn handle_update(&mut self, init: &SessionInit) {
        self.current = init.current;
        self.next = init.next;
        self.seq = init.seq;
        self.remote_key_seq = init.key_seq;

        // An authenticated update counts as a response. Keep the send nonce.
        self.advance_local_keys(0, self.send_nonce);
        self.reset_timer();
    }

    // Every local ratchet moves send → receive and next → send. Each caller
    // supplies the nonces established by its own protocol transition.
    fn advance_local_keys(&mut self, recv_nonce: u64, send_nonce: u64) {
        let (next_pub, next_priv) = box_crypto::generate_keypair();
        self.recv_pub = self.send_pub;
        self.send_pub = std::mem::replace(&mut self.next_pub, next_pub);
        let send_priv = std::mem::replace(&mut self.next_priv, next_priv);
        self.recv_priv = std::mem::replace(&mut self.send_priv, send_priv);
        self.local_key_seq = self.local_key_seq.wrapping_add(1);
        self.fix_shared(recv_nonce, send_nonce);
    }

    /// Encrypt and format a traffic message for sending.
    pub fn encrypt_traffic(&mut self, msg: &[u8]) -> Vec<u8> {
        self.send_nonce = self.send_nonce.wrapping_add(1);
        if self.send_nonce == 0 {
            self.advance_local_keys(0, 0);
        }

        let mut bs = Vec::with_capacity(SESSION_TRAFFIC_OVERHEAD + msg.len());
        bs.push(SessionType::Traffic as u8);

        // Encode varints
        encode_varint(&mut bs, self.local_key_seq);
        encode_varint(&mut bs, self.remote_key_seq);
        encode_varint(&mut bs, self.send_nonce);

        // Build inner payload: next_pub + msg
        let mut inner = Vec::with_capacity(32 + msg.len());
        inner.extend_from_slice(self.next_pub.as_bytes());
        inner.extend_from_slice(msg);

        // Encrypt
        let encrypted =
            box_crypto::seal_after_precomputation(&inner, self.send_nonce, &self.send_shared);
        bs.extend_from_slice(&encrypted);

        self.tx += msg.len() as u64;
        self.reset_timer();

        bs
    }

    /// Decrypt a traffic message. Returns the decrypted payload and whether an init should be sent.
    pub fn decrypt_traffic(&mut self, msg: &[u8]) -> Result<Vec<u8>, DecryptError> {
        if msg.len() < SESSION_TRAFFIC_OVERHEAD_MIN {
            return Err(DecryptError::TooShort);
        }
        if msg[0] != SessionType::Traffic as u8 {
            return Err(DecryptError::WrongType);
        }

        let mut encrypted = &msg[1..];
        let remote_key_seq = chop_varint(&mut encrypted).ok_or(DecryptError::VarintError)?;
        let local_key_seq = chop_varint(&mut encrypted).ok_or(DecryptError::VarintError)?;
        let nonce = chop_varint(&mut encrypted).ok_or(DecryptError::VarintError)?;

        // Key counters are unsigned wire values. A header at the boundary
        // must still pass nonce and authentication checks before any rotation.
        let from_current = remote_key_seq == self.remote_key_seq;
        let from_next = remote_key_seq == self.remote_key_seq.wrapping_add(1);
        let to_recv = local_key_seq.wrapping_add(1) == self.local_key_seq;
        let to_send = local_key_seq == self.local_key_seq;

        let (shared_key, should_rotate) = match (from_current, from_next, to_recv, to_send) {
            (true, _, true, _) => {
                // Normal case: from current to recv
                if self.recv_nonce >= nonce {
                    return Err(DecryptError::NonceReplay);
                }
                (&self.recv_shared, RotateAction::UpdateRecvNonce(nonce))
            }
            (_, true, _, true) => {
                // Remote ratcheted forward: from next to send
                if self.next_send_nonce >= nonce {
                    return Err(DecryptError::NonceReplay);
                }
                (
                    &self.next_send_shared,
                    RotateAction::RotateFromNextToSend(nonce),
                )
            }
            (_, true, true, _) => {
                // Remote ratcheted forward early: from next to recv
                if self.next_recv_nonce >= nonce {
                    return Err(DecryptError::NonceReplay);
                }
                (
                    &self.next_recv_shared,
                    RotateAction::RotateFromNextToRecv(nonce),
                )
            }
            _ => {
                // Can't make sense of their message
                return Err(DecryptError::KeyMismatch);
            }
        };

        let decrypted = box_crypto::open_after_precomputation(encrypted, nonce, shared_key)
            .ok_or(DecryptError::DecryptionFailed)?;

        if decrypted.len() < 32 {
            return Err(DecryptError::PayloadTooShort);
        }

        let inner_key = BoxPub::from_slice(&decrypted[..32]).ok_or(DecryptError::InvalidKey)?;
        let payload = decrypted[32..].to_vec();

        // Apply rotation action
        match should_rotate {
            RotateAction::UpdateRecvNonce(n) => {
                self.recv_nonce = n;
            }
            RotateAction::RotateFromNextToSend(n) => {
                self.next_send_nonce = n;
                if self.should_rotate() {
                    self.rotate_keys(inner_key, n);
                }
            }
            RotateAction::RotateFromNextToRecv(n) => {
                self.next_recv_nonce = n;
                if self.should_rotate() {
                    self.rotate_keys(inner_key, n);
                }
            }
        }

        self.rx += payload.len() as u64;
        self.reset_timer();

        Ok(payload)
    }

    fn should_rotate(&self) -> bool {
        match self.rotated {
            None => true,
            Some(t) => t.elapsed() > std::time::Duration::from_secs(60),
        }
    }

    fn rotate_keys(&mut self, inner_key: BoxPub, nonce: u64) {
        // Rotate their keys
        self.current = self.next;
        self.next = inner_key;
        self.remote_key_seq = self.remote_key_seq.wrapping_add(1);

        self.advance_local_keys(nonce, 0);
        self.rotated = Some(Instant::now());
    }

    /// Create a session init for this session.
    pub fn create_init(&self) -> SessionInit {
        SessionInit::new(&self.send_pub, &self.next_pub, self.local_key_seq)
    }

    /// Create a session ack for this session.
    pub fn create_ack(&self) -> SessionAck {
        SessionAck::new(self.create_init())
    }
}

#[derive(Debug)]
enum RotateAction {
    UpdateRecvNonce(u64),
    RotateFromNextToSend(u64),
    RotateFromNextToRecv(u64),
}

/// Errors that can occur during traffic decryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecryptError {
    /// Message too short.
    TooShort,
    /// Wrong message type.
    WrongType,
    /// Nonce replay detected.
    NonceReplay,
    /// Key sequence mismatch.
    KeyMismatch,
    /// Decryption failed.
    DecryptionFailed,
    /// Payload too short.
    PayloadTooShort,
    /// Invalid inner key.
    InvalidKey,
    /// Varint decode error.
    VarintError,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session() -> SessionInfo {
        let (current, _) = box_crypto::generate_keypair();
        let (next, _) = box_crypto::generate_keypair();
        SessionInfo::new(PublicKey::default(), current, next, 1)
    }

    fn assert_advanced(info: &SessionInfo, send: BoxPub, next: BoxPub) {
        assert_eq!(info.recv_pub, send);
        assert_eq!(info.send_pub, next);
        assert_eq!(info.recv_priv.public_key(), info.recv_pub);
        assert_eq!(info.send_priv.public_key(), info.send_pub);
        assert_eq!(info.next_priv.public_key(), info.next_pub);
        assert_ne!(info.next_pub, next);
        assert_eq!(info.local_key_seq, 1);
    }

    #[test]
    fn handshake_preserves_send_nonce_and_rejects_stale_updates() {
        let mut info = session();
        info.send_nonce = 99;
        let (send, next) = (info.send_pub, info.next_pub);
        let init = SessionInit::new(&info.current, &info.next, 7);
        assert!(info.handle_init(&init));
        assert!(!info.handle_ack(&SessionAck::new(init)));
        assert_advanced(&info, send, next);
        assert_eq!(info.remote_key_seq, 7);
        assert_eq!((info.recv_nonce, info.send_nonce), (0, 99));
    }

    #[test]
    fn traffic_rotation_retains_the_authenticated_receive_nonce() {
        let mut info = session();
        let (send, next) = (info.send_pub, info.next_pub);
        let remote = info.next;
        let (new_remote, _) = box_crypto::generate_keypair();
        info.rotate_keys(new_remote, 23);
        assert_advanced(&info, send, next);
        assert_eq!((info.current, info.next), (remote, new_remote));
        assert_eq!(info.remote_key_seq, 1);
        assert_eq!((info.recv_nonce, info.send_nonce), (23, 0));
        assert!(!info.should_rotate());
    }

    #[test]
    fn key_sequences_wrap_only_after_authentication() {
        let mut info = session();
        info.local_key_seq = u64::MAX;
        info.remote_key_seq = u64::MAX;
        let mut frame = vec![SessionType::Traffic as u8];
        encode_varint(&mut frame, 0); // remote next
        encode_varint(&mut frame, u64::MAX); // local send
        encode_varint(&mut frame, 1);
        let (new_remote, _) = box_crypto::generate_keypair();
        frame.extend(box_crypto::seal_after_precomputation(
            new_remote.as_bytes(),
            1,
            &info.next_send_shared,
        ));

        let mut damaged = frame.clone();
        *damaged.last_mut().unwrap() ^= 1;
        assert_eq!(
            info.decrypt_traffic(&damaged),
            Err(DecryptError::DecryptionFailed)
        );
        assert_eq!(
            (info.local_key_seq, info.remote_key_seq),
            (u64::MAX, u64::MAX)
        );
        assert!(info.decrypt_traffic(&frame).unwrap().is_empty());
        assert_eq!((info.local_key_seq, info.remote_key_seq), (0, 0));
        assert_eq!(info.next, new_remote);
        assert_eq!(info.decrypt_traffic(&frame), Err(DecryptError::NonceReplay));
    }

    #[test]
    fn exhausted_nonce_rotates_before_encrypting_again() {
        let mut info = session();
        let (send, next) = (info.send_pub, info.next_pub);
        info.send_nonce = u64::MAX;
        let frame = info.encrypt_traffic(b"test");
        assert_advanced(&info, send, next);
        assert_eq!(&frame[..4], &[SessionType::Traffic as u8, 1, 0, 0]);
        assert_eq!((info.recv_nonce, info.send_nonce), (0, 0));
    }
}
