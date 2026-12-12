//! Required router updates wait for capacity. Transit packets and path
//! discovery are best effort and must leave a full queue untouched.
use tokio::sync::mpsc::{self, error::TrySendError};
use tracing::debug;
use yggdrasil_link::OutgoingPacket;
use yggdrasil_types::PublicKey;
use yggdrasil_wire::{RouterAnnounce, RouterSigReq, WireEncode, WirePacketType};

pub(super) type Targeted<T> = (PublicKey, mpsc::Sender<OutgoingPacket>, T);

pub(super) struct Updates {
    pub sig_requests: Vec<Targeted<RouterSigReq>>,
    pub announcements: Vec<Targeted<RouterAnnounce>>,
    pub blooms: Vec<Targeted<Vec<u8>>>,
}

pub(super) fn encode(kind: WirePacketType, message: &impl WireEncode) -> Option<OutgoingPacket> {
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

impl Updates {
    pub(super) async fn dispatch(self) {
        for (peer, tx, req) in self.sig_requests {
            if let Some(packet) = encode(WirePacketType::ProtoSigReq, &req) {
                required(tx, peer, packet).await;
            }
        }
        for (peer, tx, ann) in self.announcements {
            if let Some(packet) = encode(WirePacketType::ProtoAnnounce, &ann) {
                required(tx, peer, packet).await;
            }
        }
        for (peer, tx, payload) in self.blooms {
            required(
                tx,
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

async fn required(tx: mpsc::Sender<OutgoingPacket>, peer: PublicKey, packet: OutgoingPacket) {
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
    try_send(tx, peer, packet);
}

pub(super) fn try_send(tx: &mpsc::Sender<OutgoingPacket>, peer: PublicKey, packet: OutgoingPacket) {
    let kind = packet.packet_type;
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
    use std::time::Duration;
    use yggdrasil_types::PrivateKey;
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

    #[tokio::test]
    async fn control_waits_for_capacity_in_order_without_blocking_the_runtime() {
        let key = PrivateKey::generate().public_key();
        let (tx, mut rx) = mpsc::channel(1);
        tx.try_send(OutgoingPacket {
            packet_type: WirePacketType::Dummy,
            payload: vec![],
        })
        .unwrap();
        let actions = Updates {
            sig_requests: vec![(key, tx.clone(), yggdrasil_wire::RouterSigReq::new(2, 3))],
            announcements: vec![],
            blooms: vec![(key, tx, vec![4, 5])],
        };
        let task = tokio::spawn(async move {
            actions.dispatch().await;
        });
        tokio::task::yield_now().await;
        assert!(!task.is_finished());
        tokio::time::timeout(Duration::from_secs(3), async {
            assert_eq!(rx.recv().await.unwrap().packet_type, WirePacketType::Dummy);
            let request = rx.recv().await.unwrap();
            assert_eq!(request.packet_type, WirePacketType::ProtoSigReq);
            let bloom = rx.recv().await.unwrap();
            assert_eq!(bloom.packet_type, WirePacketType::ProtoBloomFilter);
            assert_eq!(bloom.payload, [4, 5]);
            task.await.unwrap();
        })
        .await
        .unwrap();
    }
}
