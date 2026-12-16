//! Bridge encrypted router traffic and typed local session payloads.
use crate::proto::{DecryptedPayload, classify_decrypted_payload};
use tokio::sync::mpsc;
use tracing::{debug, trace, warn};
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
        incoming_tx: &mpsc::Sender<Vec<u8>>,
    ) {
        if traffic.dest != *self.core.public_key() {
            self.forward_traffic(traffic);
            return;
        }

        // The return path and encrypted session both belong to the original
        // sender. Traffic through a relay must keep the remote path alive.
        self.router.write().reset_path_timeout(&traffic.source);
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
        incoming_tx: &mpsc::Sender<Vec<u8>>,
    ) {
        match classify_decrypted_payload(&payload) {
            DecryptedPayload::Proto(proto) => {
                if let Some(reply) = self.core.handle_session_proto(&source, proto) {
                    self.send_session_payload(source, reply);
                }
            }
            DecryptedPayload::Traffic(packet) => {
                // Bind the inner IPv6 endpoints to the authenticated session,
                // including the /64 routed by each node. The preceding hop may
                // be a relay and is deliberately not used for this check.
                let Some(header) = crate::Ipv6Packet::parse(packet) else {
                    return;
                };
                let Some(remote) = yggdrasil_address::addr_for_key(&source) else {
                    return;
                };
                if !owns(&remote, header.source())
                    || !owns(self.core.address(), header.destination())
                {
                    return;
                }
                // Both the prefixed and legacy forms return the suffix of
                // the decrypted buffer. Reuse its allocation for delivery.
                let prefix_len = payload.len() - packet.len();
                payload.drain(..prefix_len);
                if let Err(e) = incoming_tx.try_send(payload) {
                    debug!(error = %e, "IPv6 receive queue full or closed");
                }
            }
            DecryptedPayload::Empty | DecryptedPayload::Unknown => {
                trace!("Ignoring empty or unknown session payload");
            }
        }
    }
}

fn owns(address: &crate::Address, ip: std::net::Ipv6Addr) -> bool {
    let bytes = ip.octets();
    address.as_bytes() == &bytes || bytes.starts_with(address.subnet().as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Core;
    use crate::proto::{SESSION_DUMMY, SESSION_TRAFFIC};
    use std::sync::Arc;
    use yggdrasil_types::PrivateKey;

    #[test]
    fn typed_and_legacy_packets_reuse_storage_and_invalid_tags_do_not_reach_tun() {
        let core = Arc::new(Core::with_private_key(PrivateKey::generate()).unwrap());
        let node = RoutingRuntime::new(core);
        let source = PrivateKey::generate().public_key();
        let (tx, mut rx) = mpsc::channel(1);
        let mut raw = vec![0; 40];
        raw[0] = 0x60;
        raw[8..24].copy_from_slice(yggdrasil_address::addr_for_key(&source).unwrap().as_bytes());
        raw[24..].copy_from_slice(node.core().address().as_bytes());
        for packet in [[&[SESSION_TRAFFIC][..], &raw].concat(), raw.clone()] {
            let ptr = packet.as_ptr();
            node.deliver_local(source, packet, &tx);
            let received = rx.try_recv().unwrap();
            assert_eq!(received, raw);
            assert_eq!(received.as_ptr(), ptr);
        }
        for packet in [vec![], vec![SESSION_DUMMY], vec![0x61, 0x00]] {
            node.deliver_local(source, packet, &tx);
        }
        for offset in [8, 24] {
            let mut unrelated = raw.clone();
            unrelated[offset + 4] ^= 1;
            node.deliver_local(source, unrelated, &tx);
        }
        assert!(rx.try_recv().is_err());

        raw[8] |= 1;
        raw[24] |= 1;
        raw[23] ^= 1;
        raw[39] ^= 1;
        node.deliver_local(source, raw.clone(), &tx);
        let mut overflow = raw.clone();
        overflow[7] = 1;
        node.deliver_local(source, overflow, &tx);
        assert_eq!(rx.try_recv().unwrap(), raw);
        assert!(rx.try_recv().is_err());
    }
}
