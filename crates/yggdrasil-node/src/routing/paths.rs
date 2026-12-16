//! Forwarding, path discovery and replay of one buffered packet.
use super::{RoutingRuntime, delivery};
use tokio::sync::mpsc;
use tracing::{debug, trace};
use yggdrasil_link::OutgoingPacket;
use yggdrasil_routing::Pathfinder;
use yggdrasil_types::{PeerPort, PublicKey};
use yggdrasil_wire::{PathBroken, PathLookup, PathNotify, Traffic};

impl RoutingRuntime {
    /// Handle a PathLookup packet.
    pub fn handle_path_lookup(&self, from: PublicKey, lookup: PathLookup) {
        let (self_xform, dest_xform, self_path, on_tree) = {
            let router = self.router.read();
            (
                router.transform_key(self.core.public_key()),
                router.transform_key(&lookup.dest),
                router.get_path(self.core.public_key()),
                router.is_on_tree(&from),
            )
        };

        if !on_tree {
            trace!(
                from = %hex::encode(&from.as_bytes()[..8]),
                "Dropping path lookup from off-tree peer"
            );
            return;
        }

        // Continue the bloom multicast (ironwood `_sendMulticast` on lookup dest).
        self.broadcast_lookup(&lookup, from);

        if let Some(path) = self_path.filter(|_| dest_xform == self_xform) {
            trace!(hops = path.len(), "Answering path lookup");
            let info = Pathfinder::signed_info(path, self.core.private_key());
            self.forward_path_notify(PathNotify {
                path: lookup.from,
                watermark: u64::MAX,
                source: *self.core.public_key(),
                dest: lookup.source,
                info,
            });
        }
    }

    /// Forward a PathNotify packet.
    pub fn forward_path_notify(&self, mut notify: PathNotify) {
        if let Some((next, tx)) = self.next_hop(&notify.path, &mut notify.watermark) {
            delivery::best_effort(&tx, next, &notify);
            return;
        }

        if notify.dest != *self.core.public_key() {
            debug!(
                dest = %hex::encode(&notify.dest.as_bytes()[..8]),
                "No route for path notify"
            );
            return;
        }

        // Consume the notify for ourselves and forward any cached traffic now
        // that we have a usable path.
        let cached = {
            let mut router = self.router.write();
            router.handle_path_notify(&notify)
        };

        trace!(replay = cached.is_some(), "Received path notification");
        if let Some(mut traffic) = cached.map(|b| *b) {
            if traffic.path.is_empty() {
                traffic.path = notify.info.path;
            }

            traffic.from = self
                .router
                .read()
                .get_path(self.core.public_key())
                .unwrap_or_default();
            traffic.watermark = u64::MAX;

            self.forward_traffic(traffic);
        }
    }

    /// Forward a PathBroken packet.
    pub fn forward_path_broken(&self, mut broken: PathBroken) {
        if let Some((next, tx)) = self.next_hop(&broken.path, &mut broken.watermark) {
            delivery::best_effort(&tx, next, &broken);
            return;
        }

        if broken.source != *self.core.public_key() {
            debug!(
                dest = %hex::encode(&broken.dest.as_bytes()[..8]),
                "No route for path broken"
            );
            return;
        }

        {
            let mut router = self.router.write();
            router.mark_path_broken(&broken.dest);
        }

        self.initiate_path_lookup(broken.dest, None);
    }

    pub(super) fn send_encrypted_payload(&self, dest: PublicKey, data: Vec<u8>) {
        let mut traffic = Traffic::new(*self.core.public_key(), dest, data);
        // An authenticated direct link is usable even while both nodes still
        // announce themselves as roots. Their empty coordinates would leave
        // no closer hop and lose the first session ACK. A one-hop watermark
        // also prevents a peer that routes before local delivery from relaying it.
        if let Some(tx) = self.sender(&dest) {
            traffic.watermark = 1;
            delivery::best_effort(&tx, dest, &traffic);
            return;
        }
        let route = {
            let router = self.router.read();
            router
                .get_path(&dest)
                .or_else(|| router.get_pathfinder_path(&dest))
                .map(|path| {
                    (
                        path,
                        router.get_path(self.core.public_key()).unwrap_or_default(),
                    )
                })
        };
        if let Some((path, from)) = route {
            traffic.path = path;
            traffic.from = from;
            self.forward_traffic(traffic);
            return;
        }

        self.initiate_path_lookup(dest, Some(traffic));
        debug!(dest = %hex::encode(&dest.as_bytes()[..8]), "Waiting for route to destination");
    }

    pub(super) fn forward_traffic(&self, mut traffic: Traffic) {
        if let Some((next, tx)) = self.next_hop(&traffic.path, &mut traffic.watermark) {
            debug!(peer = %hex::encode(&next.as_bytes()[..8]), dest = %hex::encode(&traffic.dest.as_bytes()[..8]), "Forwarding traffic to next hop");
            delivery::best_effort(&tx, next, &traffic);
        } else {
            debug!(dest = %hex::encode(&traffic.dest.as_bytes()[..8]), "Dropping traffic with no route");
        }
    }

    fn next_hop(
        &self,
        path: &[PeerPort],
        watermark: &mut u64,
    ) -> Option<(PublicKey, mpsc::Sender<OutgoingPacket>)> {
        // Keep the router guard until the corresponding stream has been
        // captured. Registration always updates both under this lock.
        let router = self.router.read();
        let (key, _port) = router.lookup(path, watermark)?;
        Some((key, self.sender(&key)?))
    }

    /// Bloom-multicast a PathLookup: only on-tree peers whose recv filter
    /// matches `lookup.dest` (ironwood `_sendMulticast`).
    pub(super) fn broadcast_lookup(&self, lookup: &PathLookup, from: PublicKey) {
        let hops = {
            let router = self.router.read();
            router.multicast_peers_for(&from, &lookup.dest)
        };
        trace!(peers = hops.len(), "Forwarding path lookup");
        for peer in hops {
            if let Some(tx) = self.sender(&peer) {
                delivery::best_effort(&tx, peer, lookup);
            }
        }
    }

    /// Initiate a lookup for the given destination key (which may be partial/transformed).
    pub(super) fn initiate_path_lookup(&self, dest: PublicKey, maybe_traffic: Option<Traffic>) {
        let lookup = self.router.write().begin_path_lookup(dest, maybe_traffic);
        if let Some(lookup) = lookup {
            self.broadcast_lookup(&lookup, *self.core.public_key());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Core;
    use std::sync::Arc;
    use yggdrasil_routing::{RoutingBloom, WireBloom};
    use yggdrasil_types::PrivateKey;
    use yggdrasil_wire::{WireDecode, WireEncode, WirePacketType};

    fn encode_bloom(bloom: &RoutingBloom) -> Vec<u8> {
        let mut encoded = Vec::new();
        WireBloom::from_bloom(bloom)
            .wire_encode(&mut encoded)
            .unwrap();
        encoded
    }

    fn encode_bloom_with_key(key: &PublicKey) -> Vec<u8> {
        let mut bloom = RoutingBloom::new();
        bloom.add_key(key);
        encode_bloom(&bloom)
    }

    #[tokio::test]
    async fn first_matching_peer_filter_releases_a_waiting_return_packet_once() {
        let node = || {
            RoutingRuntime::new(Arc::new(
                Core::with_private_key(PrivateKey::generate()).unwrap(),
            ))
        };
        let (local, remote) = (node(), node());
        let me = *local.core.public_key();
        let peer = *remote.core.public_key();
        let (tx, mut rx) = mpsc::channel(16);
        local.register_peer(peer, 1, 0, tx).await;
        while rx.try_recv().is_ok() {}
        local.router.write().set_on_tree(&peer, true);
        let filter = encode_bloom_with_key(&local.router.read().transform_key(&peer));
        local.send_session_payload(peer, vec![1]);
        assert_eq!(rx.try_recv().unwrap().packet_type, WirePacketType::Traffic);

        // A peer using path discovery for all outgoing packets has already
        // queued the reply, but its original lookup had no matching links.
        let reply = Traffic::new(peer, me, vec![2]);
        remote
            .router
            .write()
            .begin_path_lookup(me, Some(reply.clone()))
            .unwrap();
        local.handle_inbound_bloom(peer, 1, filter.clone()).await;
        let packet = rx.try_recv().unwrap();
        assert_eq!(packet.packet_type, WirePacketType::ProtoPathNotify);
        let notify = PathNotify::wire_decode(&mut packet.payload.as_slice()).unwrap();
        assert!(notify.check());
        assert_eq!(
            (notify.source, notify.dest, notify.watermark),
            (me, peer, 1)
        );
        let released = remote.router.write().handle_path_notify(&notify);
        assert_eq!(released.as_deref(), Some(&reply));
        local.handle_inbound_bloom(peer, 1, filter).await;
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn path_lookup_flood_only_goes_to_peers_whose_recv_bloom_matches() {
        let core = Arc::new(Core::with_private_key(PrivateKey::generate()).unwrap());
        let routing = RoutingRuntime::new(Arc::clone(&core));
        let dest = PrivateKey::generate().public_key();
        let from_peer = PrivateKey::generate().public_key();
        let hit_peer = PrivateKey::generate().public_key();
        let miss_peer = PrivateKey::generate().public_key();

        let (tx_hit, mut rx_hit) = mpsc::channel(32);
        let (tx_miss, mut rx_miss) = mpsc::channel(32);
        let (tx_from, mut rx_from) = mpsc::channel(32);
        routing.register_peer(from_peer, 1, 0, tx_from).await;
        routing.register_peer(hit_peer, 2, 0, tx_hit).await;
        routing.register_peer(miss_peer, 3, 0, tx_miss).await;

        let xform = {
            let mut router = routing.router.write();
            router.set_on_tree(&from_peer, true);
            router.set_on_tree(&hit_peer, true);
            router.set_on_tree(&miss_peer, true);
            router.transform_key(&dest)
        };
        routing
            .handle_inbound_bloom(hit_peer, 2, encode_bloom_with_key(&xform))
            .await;
        routing
            .handle_inbound_bloom(miss_peer, 3, encode_bloom(&RoutingBloom::new()))
            .await;
        routing
            .handle_inbound_bloom(from_peer, 1, encode_bloom_with_key(&xform))
            .await;

        // Ignore initial requests, announcements and bloom updates.
        for rx in [&mut rx_hit, &mut rx_miss, &mut rx_from] {
            while rx.try_recv().is_ok() {}
        }

        let lookup = PathLookup {
            source: from_peer,
            dest,
            from: vec![],
        };
        routing.handle_path_lookup(from_peer, lookup);

        let hit = rx_hit
            .try_recv()
            .expect("matching peer must get PathLookup");
        assert_eq!(hit.packet_type, WirePacketType::ProtoPathLookup);
        let mut slice = hit.payload.as_slice();
        let decoded = PathLookup::wire_decode(&mut slice).unwrap();
        assert_eq!(decoded.dest, dest);
        assert!(
            rx_miss.try_recv().is_err(),
            "peer whose recv filter misses dest must not get the lookup"
        );
        assert!(
            rx_from.try_recv().is_err(),
            "lookup must not be reflected to the sending peer"
        );

        // Originating a lookup (from self) also consults recv filters.
        routing.initiate_path_lookup(dest, None);
        let hit = rx_hit
            .try_recv()
            .expect("originated lookup still bloom-filtered");
        assert_eq!(hit.packet_type, WirePacketType::ProtoPathLookup);
        assert!(rx_miss.try_recv().is_err());
    }
}
