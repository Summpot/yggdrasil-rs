//! Bridge encoded peer filters and the tree membership managed by the router.
use super::Router;
use crate::bloom::RoutingBloom;
use yggdrasil_types::{PublicKey, WireError};

impl Router {
    pub(super) fn bloom_maintenance(&mut self) {
        let dropped = self.blooms.fix_on_tree(&self.public_key, &self.infos);
        self.queue_blooms(dropped);
    }

    fn queue_blooms(&mut self, clears: Vec<(PublicKey, RoutingBloom)>) {
        let changes = self.blooms.send_all_blooms(&self.public_key);
        for (peer, bloom) in clears.into_iter().chain(changes) {
            let mut payload = Vec::new();
            bloom.encode_to(&mut payload);
            self.pending_blooms.push((peer, payload));
        }
    }

    /// Apply an inbound `ProtoBloomFilter` payload from `from`.
    pub fn handle_inbound_bloom(&mut self, from: &PublicKey, data: &[u8]) -> Result<(), WireError> {
        self.update_peer_filter(from, data).map(|_| ())
    }

    /// Offer outstanding probes to a peer only when its new filter starts
    /// matching them. This covers startup before the first tree update.
    pub fn update_peer_filter(
        &mut self,
        from: &PublicKey,
        data: &[u8],
    ) -> Result<Vec<yggdrasil_wire::PathLookup>, WireError> {
        let mut slice = data;
        let bloom = RoutingBloom::decode_from(&mut slice)?;
        if !slice.is_empty() {
            return Err(WireError::Decode);
        }
        let probes = match self.blooms.get(from) {
            Some(peer) if peer.on_tree && peer.recv != bloom => {
                self.lookups_matching(|key, _| !peer.recv.test(key) && bloom.test(key))
            }
            _ => Vec::new(),
        };
        self.blooms.handle_bloom(from, bloom);
        Ok(probes)
    }

    /// Take encoded blooms that should be sent as `ProtoBloomFilter`.
    pub fn take_pending_blooms(&mut self) -> Vec<(PublicKey, Vec<u8>)> {
        std::mem::take(&mut self.pending_blooms)
    }

    /// Recompute and return blooms that are dirty or due for a periodic re-send.
    pub fn send_all_blooms(&mut self) -> Vec<(PublicKey, Vec<u8>)> {
        self.queue_blooms(Vec::new());
        self.take_pending_blooms()
    }

    /// Whether `peer`'s received filter says they might care about `dest`.
    pub fn bloom_should_forward(&self, peer: &PublicKey, dest: &PublicKey) -> bool {
        let xform = self.transform_key(dest);
        self.blooms
            .get(peer)
            .is_some_and(|info| info.matches(&xform))
    }

    /// On-tree peers whose recv filter matches `dest` (excluding `from`).
    pub fn multicast_peers_for(&self, from: &PublicKey, dest: &PublicKey) -> Vec<PublicKey> {
        self.blooms.multicast_peers(from, dest)
    }

    /// Test the recv filter stored for `peer` against `key`.
    pub fn recv_bloom_test(&self, peer: &PublicKey, key: &PublicKey) -> bool {
        self.blooms
            .get(peer)
            .is_some_and(|info| info.recv.test(key))
    }

    /// Mark a peer as on the spanning tree (used by tests and explicit overrides).
    pub fn set_on_tree(&mut self, key: &PublicKey, on_tree: bool) {
        self.blooms.set_on_tree(key, on_tree);
    }

    /// Whether `key` is currently marked on the spanning tree.
    pub fn is_on_tree(&self, key: &PublicKey) -> bool {
        self.blooms.is_on_tree(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DefaultCallbacks, RouterConfig};
    use std::sync::Arc;
    use yggdrasil_types::PrivateKey;
    use yggdrasil_wire::{WireDecode, WireEncode};

    #[test]
    fn inbound_bloom_updates_recv_and_lookup_forwarding() {
        let key = PrivateKey::generate();
        let config = RouterConfig::default();
        let callbacks = Arc::new(DefaultCallbacks);
        let mut router = Router::new(key, config, callbacks);
        assert!(router.become_root());

        let peer = PrivateKey::generate().public_key();
        let dest = PublicKey::from([0x42u8; 32]);
        router.add_peer(peer, 0);
        router.set_on_tree(&peer, true);

        let mut incoming = crate::bloom::RoutingBloom::new();
        incoming.add_key(&dest);
        let mut encoded = Vec::new();
        crate::bloom::WireBloom::from_bloom(&incoming)
            .wire_encode(&mut encoded)
            .unwrap();

        router.begin_path_lookup(dest, None).unwrap();
        let probes = router.update_peer_filter(&peer, &encoded).unwrap();
        assert_eq!(probes.len(), 1);
        assert_eq!(probes[0].dest, dest);
        assert!(
            router
                .update_peer_filter(&peer, &encoded)
                .unwrap()
                .is_empty()
        );
        assert!(
            router.recv_bloom_test(&peer, &dest),
            "decoded inbound bloom must make test true for that key"
        );
        assert!(
            router.bloom_should_forward(&peer, &dest),
            "lookup/multicast forwarding must consult the received filter"
        );
        let hops = router.multicast_peers_for(&router.public_key, &dest);
        assert!(hops.contains(&peer));

        // Empty filter must stop forwarding to this peer.
        let empty = crate::bloom::RoutingBloom::new();
        let mut empty_encoded = Vec::new();
        crate::bloom::WireBloom::from_bloom(&empty)
            .wire_encode(&mut empty_encoded)
            .unwrap();
        router.handle_inbound_bloom(&peer, &empty_encoded).unwrap();
        assert!(!router.bloom_should_forward(&peer, &dest));
        assert!(
            router
                .multicast_peers_for(&router.public_key, &dest)
                .is_empty()
        );
    }

    #[test]
    fn dirty_blooms_are_resent_to_on_tree_peers() {
        let key = PrivateKey::generate();
        let self_pk = key.public_key();
        let config = RouterConfig::default();
        let callbacks = Arc::new(DefaultCallbacks);
        let mut router = Router::new(key, config, callbacks);
        assert!(router.become_root());

        let peer_a = PrivateKey::generate().public_key();
        let peer_b = PrivateKey::generate().public_key();
        router.add_peer(peer_a, 0);
        router.add_peer(peer_b, 0);
        router.set_on_tree(&peer_a, true);
        router.set_on_tree(&peer_b, true);

        let dest = PublicKey::from([0x11u8; 32]);
        let mut incoming = crate::bloom::RoutingBloom::new();
        incoming.add_key(&dest);
        let mut encoded = Vec::new();
        crate::bloom::WireBloom::from_bloom(&incoming)
            .wire_encode(&mut encoded)
            .unwrap();
        router.handle_inbound_bloom(&peer_a, &encoded).unwrap();

        let sent = router.send_all_blooms();
        let for_b = sent
            .iter()
            .find(|(k, _)| *k == peer_b)
            .expect("dirty bloom re-sent to other on-tree peer");
        let mut slice = for_b.1.as_slice();
        let restored = crate::bloom::WireBloom::wire_decode(&mut slice)
            .unwrap()
            .to_bloom()
            .unwrap();
        assert!(restored.test(&dest));
        assert!(restored.test(&self_pk) || restored.test(&router.transform_key(&self_pk)));
    }
}
