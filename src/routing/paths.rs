//! Forwarding, path discovery and replay of one buffered packet.
use super::{RoutingRuntime, delivery};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use tracing::{debug, trace};
use yggdrasil_link::OutgoingPacket;
use yggdrasil_types::{PeerPort, PublicKey};
use yggdrasil_wire::{PathBroken, PathLookup, PathNotify, PathNotifyInfo, Traffic, WirePacketType};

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
            let mut info = PathNotifyInfo {
                seq: current_epoch_seconds(),
                path,
                sig: Default::default(),
            };
            info.sign(self.core.private_key());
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
            delivery::best_effort(&tx, next, WirePacketType::ProtoPathNotify, &notify);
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
            delivery::best_effort(&tx, next, WirePacketType::ProtoPathBroken, &broken);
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

        // Keep the original for discovery. A directly connected destination
        // also gets an immediate copy on the wire, after the lookup.
        let direct = self.sender(&dest).and_then(|tx| {
            delivery::encode(WirePacketType::Traffic, &traffic).map(|packet| (tx, packet))
        });
        self.initiate_path_lookup(dest, Some(traffic));
        if let Some((tx, packet)) = direct {
            delivery::try_send(&tx, dest, packet);
        } else {
            debug!(dest = %hex::encode(&dest.as_bytes()[..8]), "No route to destination");
        }
    }

    pub(super) fn forward_traffic(&self, mut traffic: Traffic) {
        if let Some((next, tx)) = self.next_hop(&traffic.path, &mut traffic.watermark) {
            debug!(peer = %hex::encode(&next.as_bytes()[..8]), dest = %hex::encode(&traffic.dest.as_bytes()[..8]), "Forwarding traffic to next hop");
            delivery::best_effort(&tx, next, WirePacketType::Traffic, &traffic);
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
    fn broadcast_lookup(&self, lookup: &PathLookup, from: PublicKey) {
        let hops = {
            let router = self.router.read();
            router.multicast_peers_for(&from, &lookup.dest)
        };
        for peer in hops {
            if let Some(tx) = self.sender(&peer) {
                delivery::best_effort(&tx, peer, WirePacketType::ProtoPathLookup, lookup);
            }
        }
    }

    /// Initiate a lookup for the given destination key (which may be partial/transformed).
    pub(super) fn initiate_path_lookup(&self, dest: PublicKey, maybe_traffic: Option<Traffic>) {
        let lookup = {
            let mut router = self.router.write();
            let xform = router.transform_key(&dest);

            if !router.should_send_lookup_for(&dest, &xform) {
                return;
            }

            let from_path = router.get_path(self.core.public_key()).unwrap_or_default();

            router.mark_lookup_sent_for(dest, xform);

            if let Some(tr) = maybe_traffic {
                router.cache_rumor_traffic(xform, tr);
            }

            PathLookup {
                source: *self.core.public_key(),
                dest,
                from: from_path,
            }
        };

        self.broadcast_lookup(&lookup, *self.core.public_key());
    }
}

fn current_epoch_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use yggdrasil::Core;
    use yggdrasil_routing::{RoutingBloom, WireBloom};
    use yggdrasil_types::PrivateKey;
    use yggdrasil_wire::{WireDecode, WireEncode};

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
