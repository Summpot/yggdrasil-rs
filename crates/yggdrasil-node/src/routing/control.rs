//! Stream registration and changes to router state share one lock order.
//! Bind each update to its stream before releasing the locks. A delayed
//! send must never be redirected to a later connection with the same key.
use std::collections::HashMap;
use std::time::Duration;

use tokio::sync::mpsc;
use tracing::debug;
use yggdrasil_link::OutgoingPacket;
use yggdrasil_routing::{Pathfinder, Router};
use yggdrasil_types::{PeerPort, PublicKey};
use yggdrasil_wire::{PathNotify, RouterAnnounce, RouterSigReq, RouterSigRes};

use super::{
    RoutingRuntime,
    delivery::{Targeted, Updates},
};

pub(super) struct Registration {
    port: PeerPort,
    tx: mpsc::Sender<OutgoingPacket>,
    last_request: Option<(u64, u64)>,
}

impl Registration {
    fn new(port: PeerPort, tx: mpsc::Sender<OutgoingPacket>) -> Self {
        Self {
            port,
            tx,
            last_request: None,
        }
    }

    fn new_request(&mut self, req: &RouterSigReq) -> bool {
        let id = (req.seq, req.nonce);
        self.last_request.replace(id) != Some(id)
    }
}

pub(super) type Peers = HashMap<PublicKey, Registration>;

fn current(peers: &Peers, key: &PublicKey, port: PeerPort) -> bool {
    peers.get(key).is_some_and(|peer| peer.port == port)
}

impl RoutingRuntime {
    pub(super) fn sender(&self, key: &PublicKey) -> Option<mpsc::Sender<OutgoingPacket>> {
        self.peers.read().get(key).map(|peer| peer.tx.clone())
    }

    pub fn is_current(&self, key: &PublicKey, port: PeerPort) -> bool {
        current(&self.peers.read(), key, port)
    }

    pub async fn register_peer(
        &self,
        key: PublicKey,
        port: PeerPort,
        priority: u8,
        tx: mpsc::Sender<OutgoingPacket>,
    ) {
        self.update_router(|router, peers| {
            if let Some(old) = peers.insert(key, Registration::new(port, tx)) {
                router.remove_peer(&key, old.port);
            }
            router.add_peer_with_port(key, port, priority);
            router.do_maintenance();
            true
        })
        .await;
    }

    pub async fn peer_disconnected(&self, key: &PublicKey, port: PeerPort) {
        self.update_router(|router, peers| {
            if !current(peers, key, port) {
                return false;
            }
            peers.remove(key);
            router.remove_peer(key, port);
            router.do_maintenance();
            true
        })
        .await;
    }

    pub async fn handle_sig_response(
        &self,
        from: PublicKey,
        port: PeerPort,
        res: RouterSigRes,
        rtt: Duration,
    ) {
        self.update_peer(from, port, |router| {
            router.handle_sig_response(&from, &res, rtt);
            router.do_maintenance();
            true
        })
        .await;
    }

    pub async fn handle_announce(&self, from: PublicKey, port: PeerPort, ann: RouterAnnounce) {
        self.update_peer(from, port, |router| {
            if router.handle_announce(&from, &ann) {
                router.do_maintenance();
            }
            true
        })
        .await;
    }

    pub async fn handle_inbound_bloom(&self, from: PublicKey, port: PeerPort, data: Vec<u8>) {
        let mut ready = None;
        let pending = self.core.sessions().is_pending(&from);
        self.update_router(|router, peers| {
            let Some(peer) = peers.get(&from).filter(|peer| peer.port == port) else {
                return false;
            };
            let needs_path = pending && !router.bloom_should_forward(&from, &from);
            match router.update_peer_filter(&from, &data) {
                Ok(probes) => {
                    // A direct Init may reach a peer before its first bloom
                    // exchange. Ironwood then holds the ACK for a signed return
                    // path, even though we are neighbors. Offer that path once
                    // when the peer first advertises reachability.
                    let path = if needs_path && router.bloom_should_forward(&from, &from) {
                        router.get_path(self.core.public_key())
                    } else {
                        None
                    };
                    if path.is_some() || !probes.is_empty() {
                        ready = Some((peer.tx.clone(), probes, path));
                    }
                    true
                }
                Err(e) => {
                    debug!(from = %hex::encode(&from.as_bytes()[..8]), error = %e, "Invalid bloom filter");
                    false
                }
            }
        })
        .await;
        if let Some((tx, probes, path)) = ready {
            if let Some(path) = path {
                let notify = PathNotify {
                    source: *self.core.public_key(),
                    dest: from,
                    path: Vec::new(),
                    watermark: 1,
                    info: Pathfinder::signed_info(path, self.core.private_key()),
                };
                super::delivery::best_effort(&tx, from, &notify);
            }
            for probe in probes {
                super::delivery::best_effort(&tx, from, &probe);
            }
        }
    }

    pub async fn maintenance_tick(&self) {
        self.update_router(|router, _| {
            router.do_maintenance();
            true
        })
        .await;
        let pending = self.router.read().pending_path_lookups();
        for lookup in pending {
            self.broadcast_lookup(&lookup, *self.core.public_key());
        }
    }

    async fn update_peer(
        &self,
        key: PublicKey,
        port: PeerPort,
        update: impl FnOnce(&mut Router) -> bool,
    ) {
        self.update_router(|router, peers| current(peers, &key, port) && update(router))
            .await;
    }

    async fn update_router(&self, change: impl FnOnce(&mut Router, &mut Peers) -> bool) {
        let updates = {
            let mut router = self.router.write();
            let mut peers = self.peers.write();
            if !change(&mut router, &mut peers) {
                return;
            }
            Updates {
                sig_requests: router
                    .pending_requests()
                    .into_iter()
                    .filter_map(|(key, req)| {
                        let peer = peers.get_mut(&key)?;
                        peer.new_request(&req).then(|| (key, peer.tx.clone(), req))
                    })
                    .collect(),
                announcements: bind(&peers, router.collect_announcements()),
                blooms: bind(&peers, router.take_pending_blooms()),
            }
        };
        updates.dispatch().await;
    }
}

fn bind<T>(peers: &Peers, messages: Vec<(PublicKey, T)>) -> Vec<Targeted<T>> {
    messages
        .into_iter()
        .filter_map(|(key, msg)| {
            let peer = peers.get(&key)?;
            Some((key, peer.tx.clone(), msg))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Core;
    use std::sync::Arc;
    use yggdrasil_types::PrivateKey;
    use yggdrasil_wire::WirePacketType;

    #[tokio::test]
    async fn stale_disconnect_keeps_the_replacement_stream_and_cleans_all_state_at_the_end() {
        let core = Arc::new(Core::with_private_key(PrivateKey::generate()).unwrap());
        let routing = RoutingRuntime::new(core);
        let key = PrivateKey::generate().public_key();
        let (old, mut old_rx) = mpsc::channel(16);
        let (current, mut current_rx) = mpsc::channel(16);
        routing.register_peer(key, 11, 0, old).await;
        assert_eq!(
            old_rx.try_recv().unwrap().packet_type,
            WirePacketType::ProtoSigReq
        );
        routing.register_peer(key, 12, 0, current.clone()).await;
        assert_eq!(
            current_rx.try_recv().unwrap().packet_type,
            WirePacketType::ProtoSigReq
        );
        routing.peer_disconnected(&key, 11).await;
        assert!(routing.is_current(&key, 12));
        assert!(routing.sender(&key).unwrap().same_channel(&current));
        assert_ne!(routing.peers.read()[&key].last_request, None);
        routing.maintenance_tick().await;
        while let Ok(packet) = current_rx.try_recv() {
            assert_ne!(packet.packet_type, WirePacketType::ProtoSigReq);
        }

        routing.peer_disconnected(&key, 12).await;
        assert!(routing.router.read().pending_requests().is_empty());
        assert!(routing.peers.read().is_empty());
    }

    #[tokio::test]
    async fn replacing_a_full_queue_keeps_old_updates_off_the_new_stream() {
        let core = Arc::new(Core::with_private_key(PrivateKey::generate()).unwrap());
        let routing = RoutingRuntime::new(core);
        let key = PrivateKey::generate().public_key();
        let (old, mut old_rx) = mpsc::channel(1);
        let mut first = std::pin::pin!(routing.register_peer(key, 11, 0, old));
        tokio::select! {
            biased;
            _ = &mut first => panic!("expected the announcement to wait behind the request"),
            _ = std::future::ready(()) => {}
        }
        assert!(routing.is_current(&key, 11));
        let (current, mut current_rx) = mpsc::channel(16);
        routing.register_peer(key, 12, 0, current).await;
        let new_count = current_rx.len();
        assert!(new_count >= 2);

        assert_eq!(
            old_rx.try_recv().unwrap().packet_type,
            WirePacketType::ProtoSigReq
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(first, async {
                assert_eq!(
                    old_rx.recv().await.unwrap().packet_type,
                    WirePacketType::ProtoAnnounce
                );
                while old_rx.recv().await.is_some() {}
            });
        })
        .await
        .unwrap();
        assert_eq!(current_rx.len(), new_count);
        assert_eq!(
            current_rx.try_recv().unwrap().packet_type,
            WirePacketType::ProtoSigReq
        );
    }

    #[test]
    fn duplicate_suppression_is_scoped_to_a_stream_and_includes_nonce() {
        let (tx, _rx) = mpsc::channel(1);
        let mut peer = Registration::new(1, tx.clone());
        let request = RouterSigReq::new(1, 2);
        assert!(peer.new_request(&request));
        assert!(!peer.new_request(&request));
        assert!(peer.new_request(&RouterSigReq::new(1, 3)));
        assert!(peer.new_request(&request));
        assert!(Registration::new(2, tx).new_request(&request));
    }
}
