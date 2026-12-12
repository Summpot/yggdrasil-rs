//! Required router updates wait for capacity. Transit packets and path
//! discovery are best effort and must leave a full queue untouched.
use std::collections::HashMap;

use futures::future::join_all;
use tokio::sync::mpsc::{self, error::TrySendError};
use tracing::debug;
use yggdrasil_link::OutgoingPacket;
use yggdrasil_types::PublicKey;
use yggdrasil_wire::{RouterAnnounce, RouterSigReq, WirePacket, WirePacketType};

pub(super) type Targeted<T> = (PublicKey, mpsc::Sender<OutgoingPacket>, T);

pub(super) struct Updates {
    pub sig_requests: Vec<Targeted<RouterSigReq>>,
    pub announcements: Vec<Targeted<RouterAnnounce>>,
    pub blooms: Vec<Targeted<Vec<u8>>>,
}

pub(super) fn encode<T: WirePacket>(message: &T) -> Option<OutgoingPacket> {
    OutgoingPacket::encode(message)
        .inspect_err(|error| debug!(kind = ?T::TYPE, %error, "Failed to encode peer packet"))
        .ok()
}

impl Updates {
    pub(super) async fn dispatch(self) {
        // One batch binds a single sender per key under the router lock. Only
        // allocate a backlog for full queues. Once a stream is waiting, keep
        // later messages behind its first unsent packet.
        let mut waiting =
            HashMap::<PublicKey, (mpsc::Sender<OutgoingPacket>, Vec<OutgoingPacket>)>::new();
        let mut deliver = |peer, tx: mpsc::Sender<OutgoingPacket>, packet| {
            if let Some((bound, packets)) = waiting.get_mut(&peer) {
                debug_assert!(bound.same_channel(&tx));
                packets.push(packet);
            } else if let Some(packet) = enqueue(&tx, peer, packet) {
                waiting.insert(peer, (tx, vec![packet]));
            }
        };
        for (peer, tx, req) in self.sig_requests {
            if let Some(packet) = encode(&req) {
                deliver(peer, tx, packet);
            }
        }
        for (peer, tx, ann) in self.announcements {
            if let Some(packet) = encode(&ann) {
                deliver(peer, tx, packet);
            }
        }
        for (peer, tx, payload) in self.blooms {
            deliver(
                peer,
                tx,
                OutgoingPacket {
                    packet_type: WirePacketType::ProtoBloomFilter,
                    payload,
                },
            );
        }

        // Wait concurrently without detaching sends from the dispatching task.
        join_all(waiting.into_iter().map(|(peer, (tx, packets))| async move {
            for packet in packets {
                let kind = packet.packet_type;
                if tx.send(packet).await.is_err() {
                    debug!(peer = %hex::encode(&peer.as_bytes()[..8]), ?kind, "Peer channel closed");
                    break;
                }
            }
        })).await;
    }
}

pub(super) fn best_effort(
    tx: &mpsc::Sender<OutgoingPacket>,
    peer: PublicKey,
    message: &impl WirePacket,
) {
    let Some(packet) = encode(message) else {
        return;
    };
    try_send(tx, peer, packet);
}

pub(super) fn try_send(tx: &mpsc::Sender<OutgoingPacket>, peer: PublicKey, packet: OutgoingPacket) {
    if let Some(packet) = enqueue(tx, peer, packet) {
        debug!(peer = %hex::encode(&peer.as_bytes()[..8]), kind=?packet.packet_type, "Dropping packet due to backpressure");
    }
}

/// Return the original packet only if the sender can retry it.
fn enqueue(
    tx: &mpsc::Sender<OutgoingPacket>,
    peer: PublicKey,
    packet: OutgoingPacket,
) -> Option<OutgoingPacket> {
    match tx.try_send(packet) {
        Ok(()) => None,
        Err(TrySendError::Full(packet)) => Some(packet),
        Err(TrySendError::Closed(packet)) => {
            debug!(peer = %hex::encode(&peer.as_bytes()[..8]), kind=?packet.packet_type, "Peer channel closed");
            None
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
        best_effort(&tx, key, &path);
        assert_eq!(rx.try_recv().unwrap().payload, [1]);
        assert!(rx.try_recv().is_err());
        drop(rx);
        best_effort(&tx, key, &path);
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

    #[tokio::test]
    async fn one_full_queue_cannot_delay_updates_for_another_peer() {
        let blocked = PrivateKey::generate().public_key();
        let ready = PrivateKey::generate().public_key();
        let (slow, mut slow_rx) = mpsc::channel(1);
        let (fast, mut fast_rx) = mpsc::channel(1);
        slow.try_send(OutgoingPacket {
            packet_type: WirePacketType::Dummy,
            payload: vec![],
        })
        .unwrap();
        let updates = Updates {
            sig_requests: vec![
                (blocked, slow.clone(), RouterSigReq::new(1, 1)),
                (ready, fast.clone(), RouterSigReq::new(2, 2)),
            ],
            announcements: vec![],
            blooms: vec![(blocked, slow, vec![1]), (ready, fast, vec![2])],
        };
        let dispatch = tokio::spawn(updates.dispatch());
        tokio::time::timeout(Duration::from_secs(3), async {
            assert_eq!(
                fast_rx.recv().await.unwrap().packet_type,
                WirePacketType::ProtoSigReq
            );
            assert_eq!(fast_rx.recv().await.unwrap().payload, [2]);
        })
        .await
        .expect("a slow peer blocked another peer");
        assert!(!dispatch.is_finished());
        tokio::time::timeout(Duration::from_secs(3), async {
            assert_eq!(
                slow_rx.recv().await.unwrap().packet_type,
                WirePacketType::Dummy
            );
            assert_eq!(
                slow_rx.recv().await.unwrap().packet_type,
                WirePacketType::ProtoSigReq
            );
            assert_eq!(slow_rx.recv().await.unwrap().payload, [1]);
            dispatch.await.unwrap();
        })
        .await
        .expect("deferred control updates did not drain");
    }

    #[tokio::test]
    async fn cancellation_drops_blocked_updates_with_their_dispatcher() {
        let key = PublicKey::default();
        let (tx, mut rx) = mpsc::channel(1);
        let actions = Updates {
            sig_requests: vec![],
            announcements: vec![],
            blooms: vec![(key, tx.clone(), vec![1]), (key, tx, vec![2])],
        };
        {
            let mut dispatch = std::pin::pin!(actions.dispatch());
            assert!(futures::poll!(&mut dispatch).is_pending());
        }
        assert_eq!(rx.try_recv().unwrap().payload, [1]);
        assert!(rx.is_closed());
        assert!(rx.try_recv().is_err());
    }
}
