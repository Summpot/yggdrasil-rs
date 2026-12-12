//! Bridge encrypted router traffic and typed local session payloads.
use tokio::sync::mpsc;
use tracing::{debug, trace, warn};
use yggdrasil::proto::{DecryptedPayload, classify_decrypted_payload};
use yggdrasil_session::{HandleResult, SessionInit, WriteResult};
use yggdrasil_types::PublicKey;
use yggdrasil_wire::Traffic;

use super::RoutingRuntime;

impl RoutingRuntime {
    pub fn send_session_payload(&self, dest: PublicKey, payload: Vec<u8>) {
        match self.core.sessions().write_to(dest, payload) {
            WriteResult::Send { data } => self.send_encrypted_payload(dest, data),
            WriteResult::NeedInit { dest, init } => self.send_init(dest, init),
        }
    }

    fn send_init(&self, dest: PublicKey, init: SessionInit) {
        match self.core.sessions().encrypt_init(&dest, &init) {
            Ok(data) => self.send_encrypted_payload(dest, data),
            Err(e) => {
                warn!(dest = %hex::encode(&dest.as_bytes()[..8]), error = %e, "Failed to encrypt session init")
            }
        }
    }

    pub fn handle_incoming_traffic(
        &self,
        from: PublicKey,
        traffic: Traffic,
        incoming_tx: &mpsc::UnboundedSender<Vec<u8>>,
    ) {
        if traffic.dest != *self.core.public_key() {
            self.forward_traffic(traffic);
            return;
        }

        // Path lifetime follows the immediate hop. The encrypted session
        // belongs to the original sender, possibly several hops away.
        self.router.write().reset_path_timeout(&from);
        let sessions = self.core.sessions();
        match sessions.handle_data(&traffic.source, &traffic.payload) {
            HandleResult::Received { payload } => {
                self.deliver_local(traffic.source, payload, incoming_tx);
            }
            HandleResult::SendInit { dest, init } => self.send_init(dest, init),
            HandleResult::SendAck {
                dest,
                ack,
                buffered_data,
            } => {
                match sessions.encrypt_ack(&dest, &ack) {
                    Ok(data) => self.send_encrypted_payload(dest, data),
                    Err(e) => {
                        debug!(dest = %hex::encode(&dest.as_bytes()[..8]), error = %e, "Failed to encrypt session ack")
                    }
                }
                if let Some(data) = buffered_data {
                    self.send_session_payload(dest, data);
                }
            }
            HandleResult::SendBuffered { dest, data } => self.send_session_payload(dest, data),
            HandleResult::Ignored => trace!("Ignored session packet"),
            HandleResult::Error => {
                debug!(from = %hex::encode(&from.as_bytes()[..8]), "Error handling traffic packet")
            }
        }
    }

    fn deliver_local(
        &self,
        source: PublicKey,
        mut payload: Vec<u8>,
        incoming_tx: &mpsc::UnboundedSender<Vec<u8>>,
    ) {
        match classify_decrypted_payload(&payload) {
            DecryptedPayload::Proto(proto) => {
                if let Some(reply) = self.core.handle_session_proto(&source, proto) {
                    self.send_session_payload(source, reply);
                }
            }
            DecryptedPayload::Traffic(packet) => {
                // Both the prefixed and legacy forms return the suffix of
                // the decrypted buffer. Reuse its allocation for the TUN.
                let prefix_len = payload.len() - packet.len();
                payload.drain(..prefix_len);
                if let Err(e) = incoming_tx.send(payload) {
                    debug!(error = %e, "Failed to deliver decrypted packet to TUN channel");
                }
            }
            DecryptedPayload::Empty | DecryptedPayload::Unknown => {
                trace!("Ignoring empty or unknown session payload");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use yggdrasil::Core;
    use yggdrasil::proto::{SESSION_DUMMY, SESSION_TRAFFIC};
    use yggdrasil_types::PrivateKey;

    #[test]
    fn typed_and_legacy_packets_reuse_storage_and_invalid_tags_do_not_reach_tun() {
        let core = Arc::new(Core::with_private_key(PrivateKey::generate()).unwrap());
        let node = RoutingRuntime::new(core);
        let source = PrivateKey::generate().public_key();
        let (tx, mut rx) = mpsc::unbounded_channel();
        for packet in [vec![SESSION_TRAFFIC, 0x60, 0xab], vec![0x60, 0xab]] {
            let ptr = packet.as_ptr();
            node.deliver_local(source, packet, &tx);
            let received = rx.try_recv().unwrap();
            assert_eq!(received, [0x60, 0xab]);
            assert_eq!(received.as_ptr(), ptr);
        }
        for packet in [vec![], vec![SESSION_DUMMY], vec![0x61, 0x00]] {
            node.deliver_local(source, packet, &tx);
        }
        assert!(rx.try_recv().is_err());
    }
}
