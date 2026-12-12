//! Session initialization and acknowledgment messages.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

use yggdrasil_crypto::{
    box_crypto::{self, BoxPriv, BoxPub},
    conversion::ed_to_curve25519_public,
};
use yggdrasil_types::sizes::{BOX_PUBLIC_KEY_SIZE, SIGNATURE_SIZE};
use yggdrasil_types::{PublicKey, SecretKey, Signature, WireError};

use crate::{GroupAuth, SESSION_ACK_SIZE, SESSION_INIT_SIZE, SessionType};

/// Tracks the last session init sequence number so that repeated inits within
/// the same second still advance and are accepted by Go nodes.
static LAST_SESSION_SEQ: AtomicU64 = AtomicU64::new(0);

/// Generate a monotonically increasing session init sequence number.
fn next_session_seq() -> u64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    loop {
        let prev = LAST_SESSION_SEQ.load(Ordering::Relaxed);
        let candidate = std::cmp::max(now, prev.saturating_add(1));
        match LAST_SESSION_SEQ.compare_exchange(
            prev,
            candidate,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return candidate,
            Err(_) => continue,
        }
    }
}

/// Init and Ack authenticate the same bytes, excluding the outer packet tag.
fn signed_bytes(auth: &GroupAuth, ephemeral: &BoxPub, fields: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new([auth.preimage(), ephemeral.as_bytes().as_slice(), fields].concat())
}

/// Session initialization message.
#[derive(Debug, Clone)]
pub struct SessionInit {
    /// Current box public key.
    pub current: BoxPub,
    /// Next box public key (for ratcheting).
    pub next: BoxPub,
    /// Key sequence number.
    pub key_seq: u64,
    /// Sequence number (timestamp).
    pub seq: u64,
}

impl SessionInit {
    /// Create a new session init message.
    pub fn new(current: &BoxPub, next: &BoxPub, key_seq: u64) -> Self {
        Self {
            current: *current,
            next: *next,
            key_seq,
            seq: next_session_seq(),
        }
    }

    /// Encrypt the session init message.
    pub fn encrypt(
        &self,
        from: &SecretKey,
        to: &PublicKey,
        auth: &GroupAuth,
    ) -> Result<Vec<u8>, WireError> {
        tracing::debug!(
            to = %hex::encode(&to.as_bytes()[..8]),
            key_seq = self.key_seq,
            seq = self.seq,
            "Session Init: Encrypting Init message"
        );

        // Generate ephemeral box keys
        let (from_pub, from_priv) = box_crypto::generate_keypair();

        // Convert destination ed25519 key to curve25519
        let to_box = ed_to_curve25519_public(to).ok_or(WireError::InvalidData)?;

        let mut payload = Vec::with_capacity(crate::INIT_PAYLOAD_SIZE);
        payload.resize(SIGNATURE_SIZE, 0);
        payload.extend_from_slice(self.current.as_bytes());
        payload.extend_from_slice(self.next.as_bytes());
        payload.extend_from_slice(&self.key_seq.to_be_bytes());
        payload.extend_from_slice(&self.seq.to_be_bytes());

        let sig = from.sign(&signed_bytes(auth, &from_pub, &payload[SIGNATURE_SIZE..]));
        payload[..SIGNATURE_SIZE].copy_from_slice(sig.as_bytes());

        // Encrypt with precomputed shared secret
        let shared = box_crypto::precompute(&to_box, &from_priv);
        let encrypted = box_crypto::seal_after_precomputation(&payload, 0, &shared);

        // Assemble final message
        let mut data = Vec::with_capacity(SESSION_INIT_SIZE);
        data.push(SessionType::Init as u8);
        data.extend_from_slice(from_pub.as_bytes());
        data.extend_from_slice(&encrypted);

        tracing::debug!(
            to = %hex::encode(&to.as_bytes()[..8]),
            data_len = data.len(),
            "Session Init: Init message encrypted successfully"
        );

        Ok(data)
    }

    /// Decrypt a session init message.
    pub fn decrypt(
        priv_key: &BoxPriv,
        from: &PublicKey,
        data: &[u8],
        auth: &GroupAuth,
    ) -> Option<Self> {
        tracing::debug!(
            from = %hex::encode(&from.as_bytes()[..8]),
            data_len = data.len(),
            expected_len = SESSION_INIT_SIZE,
            "Session Init: Attempting to decrypt Init message"
        );

        if data.len() != SESSION_INIT_SIZE {
            tracing::warn!(
                from = %hex::encode(&from.as_bytes()[..8]),
                data_len = data.len(),
                expected = SESSION_INIT_SIZE,
                "Session Init: Invalid Init message length"
            );
            return None;
        }

        let (ephemeral, encrypted) = data[1..].split_first_chunk::<BOX_PUBLIC_KEY_SIZE>()?;
        let from_box = BoxPub::from(*ephemeral);
        let shared = box_crypto::precompute(&from_box, priv_key);
        let payload = box_crypto::open_after_precomputation(encrypted, 0, &shared)?;
        let (signature, fields) = payload.split_first_chunk::<SIGNATURE_SIZE>()?;
        if !from.is_valid()
            || !from.verify(
                &signed_bytes(auth, &from_box, fields),
                &Signature::from_bytes(signature),
            )
        {
            return None;
        }

        let (current, fields) = fields.split_first_chunk::<BOX_PUBLIC_KEY_SIZE>()?;
        let (next, fields) = fields.split_first_chunk::<BOX_PUBLIC_KEY_SIZE>()?;
        let (key_seq, seq) = fields.split_first_chunk::<8>()?;
        let current = BoxPub::from(*current);
        let next = BoxPub::from(*next);
        let key_seq = u64::from_be_bytes(*key_seq);
        let seq = u64::from_be_bytes(seq.try_into().ok()?);

        tracing::info!(
            from = %hex::encode(&from.as_bytes()[..8]),
            current = %hex::encode(current.as_bytes()),
            next = %hex::encode(next.as_bytes()),
            key_seq = key_seq,
            seq = seq,
            "Session Init: Init message decrypted and verified successfully"
        );

        Some(Self {
            current,
            next,
            key_seq,
            seq,
        })
    }
}

/// Session acknowledgment message.
#[derive(Debug, Clone)]
pub struct SessionAck {
    /// The inner session init.
    pub inner: SessionInit,
}

impl SessionAck {
    /// Create a new session ack.
    pub fn new(init: SessionInit) -> Self {
        Self { inner: init }
    }

    /// Encrypt the session ack message.
    pub fn encrypt(
        &self,
        from: &SecretKey,
        to: &PublicKey,
        auth: &GroupAuth,
    ) -> Result<Vec<u8>, WireError> {
        tracing::debug!(
            to = %hex::encode(&to.as_bytes()[..8]),
            "Session Ack: Encrypting Ack message"
        );
        let mut data = self.inner.encrypt(from, to, auth)?;
        data[0] = SessionType::Ack as u8;
        tracing::debug!(
            to = %hex::encode(&to.as_bytes()[..8]),
            data_len = data.len(),
            "Session Ack: Ack message encrypted successfully"
        );
        Ok(data)
    }

    /// Decrypt a session ack message.
    pub fn decrypt(
        priv_key: &BoxPriv,
        from: &PublicKey,
        data: &[u8],
        auth: &GroupAuth,
    ) -> Option<Self> {
        tracing::debug!(
            from = %hex::encode(&from.as_bytes()[..8]),
            data_len = data.len(),
            packet_type = data.first().copied().unwrap_or(255),
            "Session Ack: Attempting to decrypt Ack message"
        );

        if data.len() != SESSION_ACK_SIZE || data[0] != SessionType::Ack as u8 {
            tracing::warn!(
                from = %hex::encode(&from.as_bytes()[..8]),
                data_len = data.len(),
                packet_type = data.first().copied().unwrap_or(255),
                expected_len = SESSION_ACK_SIZE,
                expected_type = SessionType::Ack as u8,
                "Session Ack: Invalid Ack message"
            );
            return None;
        }

        // SessionInit decodes the common body after the validated tag.
        SessionInit::decrypt(priv_key, from, data, auth).map(Self::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use yggdrasil_types::PrivateKey;

    fn roundtrip(sender_password: &str, receiver_password: &str) -> bool {
        let sender = PrivateKey::generate();
        let receiver = PrivateKey::generate();
        let receiver_box = yggdrasil_crypto::conversion::ed_to_curve25519_secret(&receiver);
        let (current, _) = box_crypto::generate_keypair();
        let (next, _) = box_crypto::generate_keypair();
        let init = SessionInit::new(&current, &next, 1);
        let data = init
            .encrypt(
                &sender,
                &receiver.public_key(),
                &GroupAuth::new(sender_password),
            )
            .unwrap();
        SessionInit::decrypt(
            &receiver_box,
            &sender.public_key(),
            &data,
            &GroupAuth::new(receiver_password),
        )
        .is_some()
    }

    #[test]
    fn session_init_without_password() {
        assert!(roundtrip("", ""));
    }

    #[test]
    fn session_init_same_group_password() {
        assert!(roundtrip("shared-password", "shared-password"));
    }

    #[test]
    fn session_init_rejects_mismatched_group_password() {
        assert!(!roundtrip("shared-password", "wrong-password"));
        assert!(!roundtrip("shared-password", ""));
        assert!(!roundtrip("", "shared-password"));
    }
}
