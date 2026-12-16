//! Authenticate inbound packets and decide which response to send.
//! The parent owns peer state, promotion and locking.
use yggdrasil_crypto::box_crypto;
use yggdrasil_types::PublicKey;

use super::{HandleResult, SessionManager};
use crate::{SessionAck, SessionInit, SessionType, info::DecryptError};

impl SessionManager {
    /// Handle incoming session data.
    pub fn handle_data(&self, from: &PublicKey, data: &[u8]) -> HandleResult {
        if data.is_empty() {
            return HandleResult::Ignored;
        }

        let packet_type = SessionType::from_byte(data[0]);
        tracing::debug!(
            from = %hex::encode(&from.as_bytes()[..8]),
            packet_type = data[0],
            data_len = data.len(),
            packet_name = match packet_type {
                Some(SessionType::Dummy) => "Dummy",
                Some(SessionType::Init) => "Init",
                Some(SessionType::Ack) => "Ack",
                Some(SessionType::Traffic) => "Traffic",
                None => "Unknown",
            },
            "Session: Received packet"
        );

        let decoded = match packet_type {
            None | Some(SessionType::Dummy) => return HandleResult::Ignored,
            Some(SessionType::Traffic) => return self.handle_traffic(from, data),
            Some(SessionType::Init) => {
                SessionInit::decrypt(&self.secret_box, from, data, &self.group_auth)
                    .map(|init| self.handle_init(from, &init))
            }
            Some(SessionType::Ack) => {
                SessionAck::decrypt(&self.secret_box, from, data, &self.group_auth)
                    .map(|ack| self.handle_ack(from, &ack))
            }
        };
        decoded.unwrap_or_else(|| {
            tracing::warn!(
                from = %hex::encode(&from.as_bytes()[..8]),
                packet_type = data[0],
                "Session: Failed to decrypt handshake"
            );
            HandleResult::Error
        })
    }

    pub(super) fn handle_init(&self, from: &PublicKey, init: &SessionInit) -> HandleResult {
        self.with_session_for_init(from, init, |info, buffered_data, _| HandleResult::SendAck {
            dest: *from,
            ack: info.create_ack(),
            buffered_data,
        })
    }

    fn handle_ack(&self, from: &PublicKey, ack: &SessionAck) -> HandleResult {
        self.with_session_for_init(from, &ack.inner, |info, data, fresh_keys| match data {
            Some(data) => HandleResult::SendBuffered { dest: *from, data },
            // After a restart the stateless Init used disposable keys. The
            // first authenticated Ack installs fresh keys, which the remote
            // must learn before its traffic can be decrypted. As in Ironwood,
            // an Ack on an existing session never triggers another Ack.
            None if fresh_keys => HandleResult::SendAck {
                dest: *from,
                ack: info.create_ack(),
                buffered_data: None,
            },
            None => HandleResult::Ignored,
        })
    }

    fn handle_traffic(&self, pub_key: &PublicKey, msg: &[u8]) -> HandleResult {
        self.with_active(pub_key, |info| {
            tracing::debug!(
                from = %hex::encode(&pub_key.as_bytes()[..8]),
                recv_nonce = info.recv_nonce,
                next_recv_nonce = info.next_recv_nonce,
                msg_len = msg.len(),
                "Session: Found existing session, attempting to decrypt traffic"
            );
            match info.decrypt_traffic(msg) {
                Ok(payload) => {
                    tracing::debug!(
                        from = %hex::encode(&pub_key.as_bytes()[..8]),
                        payload_len = payload.len(),
                        "Session: Traffic decrypted successfully"
                    );
                    HandleResult::Received { payload }
                }
                Err(DecryptError::KeyMismatch) => {
                    tracing::warn!(
                        from = %hex::encode(&pub_key.as_bytes()[..8]),
                        "Session: Key mismatch, sending Init to resync"
                    );
                    let init = info.create_init();
                    HandleResult::SendInit {
                        dest: *pub_key,
                        init,
                    }
                }
                Err(e) => {
                    tracing::error!(
                        from = %hex::encode(&pub_key.as_bytes()[..8]),
                        error = ?e,
                        "Session: Failed to decrypt traffic"
                    );
                    HandleResult::Error
                }
            }
        })
        .unwrap_or_else(|| {
            tracing::warn!(
                from = %hex::encode(&pub_key.as_bytes()[..8]),
                "Session: No session found for traffic, sending ephemeral Init"
            );
            // Unknown traffic is unauthenticated. Keep no keys or peer state.
            let (current_pub, _) = box_crypto::generate_keypair();
            let (next_pub, _) = box_crypto::generate_keypair();
            let init = SessionInit::new(&current_pub, &next_pub, 0);
            HandleResult::SendInit {
                dest: *pub_key,
                init,
            }
        })
    }
}
