//! Required router updates wait for capacity. Transit packets and path
//! discovery are best effort and must leave a full queue untouched.
use tokio::sync::mpsc::{self, error::TrySendError};
use tracing::{debug, trace};
use yggdrasil_link::OutgoingPacket;
use yggdrasil_types::PublicKey;
use yggdrasil_wire::{WireEncode, WirePacketType};

use super::{PeerRegistry, RouterActions, RoutingRuntime};

fn encode(kind: WirePacketType, message: &impl WireEncode) -> Option<OutgoingPacket> {
    let mut payload = Vec::new();
    if let Err(error) = message.wire_encode(&mut payload) {
        debug!(?kind, %error, "Failed to encode peer packet");
        return None;
    }
    Some(OutgoingPacket {
        packet_type: kind,
        payload,
    })
}

impl RoutingRuntime {
    pub(super) async fn dispatch(&self, actions: RouterActions, registry: &PeerRegistry) {
        for (peer, req) in actions.sig_requests {
            if let Some(packet) = encode(WirePacketType::ProtoSigReq, &req) {
                required(registry, peer, packet).await;
            }
        }
        for (peer, ann) in actions.announcements {
            if let Some(packet) = encode(WirePacketType::ProtoAnnounce, &ann) {
                required(registry, peer, packet).await;
            }
        }
        for (peer, payload) in actions.blooms {
            required(
                registry,
                peer,
                OutgoingPacket {
                    packet_type: WirePacketType::ProtoBloomFilter,
                    payload,
                },
            )
            .await;
        }
    }
}

async fn required(registry: &PeerRegistry, peer: PublicKey, packet: OutgoingPacket) {
    // Release the map guard before suspending. A full channel must not
    // prevent the receiver's owner from replacing or retiring the stream.
    let Some(tx) = registry.get(&peer).map(|entry| entry.value().clone()) else {
        trace!(peer = %hex::encode(&peer.as_bytes()[..8]), "No channel for router update");
        return;
    };
    let kind = packet.packet_type;
    if tx.send(packet).await.is_err() {
        debug!(peer = %hex::encode(&peer.as_bytes()[..8]), ?kind, "Peer channel closed");
    }
}

pub(super) fn best_effort(
    tx: &mpsc::Sender<OutgoingPacket>,
    peer: PublicKey,
    kind: WirePacketType,
    message: &impl WireEncode,
) {
    let Some(packet) = encode(kind, message) else {
        return;
    };
    match tx.try_send(packet) {
        Ok(()) => {}
        Err(TrySendError::Full(_)) => {
            debug!(peer = %hex::encode(&peer.as_bytes()[..8]), ?kind, "Dropping packet due to backpressure");
        }
        Err(TrySendError::Closed(_)) => {
            debug!(peer = %hex::encode(&peer.as_bytes()[..8]), ?kind, "Peer channel closed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use yggdrasil_wire::PathLookup;

    #[test]
    fn a_full_queue_keeps_its_existing_packet() {
        let (tx, mut rx) = mpsc::channel(1);
        tx.try_send(OutgoingPacket {
            packet_type: WirePacketType::Dummy,
            payload: vec![1],
        })
        .unwrap();
        let key = PublicKey::default();
        let path = PathLookup {
            source: key,
            dest: key,
            from: vec![],
        };
        best_effort(&tx, key, WirePacketType::ProtoPathLookup, &path);
        assert_eq!(rx.try_recv().unwrap().payload, [1]);
        assert!(rx.try_recv().is_err());
        drop(rx);
        best_effort(&tx, key, WirePacketType::ProtoPathLookup, &path);
    }
}
