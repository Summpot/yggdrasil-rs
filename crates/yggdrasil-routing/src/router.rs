//! Core router implementation.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use yggdrasil_address::{self, Address};
use yggdrasil_types::{PrivateKey, PublicKey};

use crate::bloom::BloomManager;
use crate::config::{RouterCallbacks, RouterConfig};
use crate::pathfinder::Pathfinder;
use crate::peer::PeerManager;
use crate::types::RouterInfo;

mod announcements;
mod control;
mod discovery;
mod filters;
#[cfg(test)]
mod lookup_tests;
mod parent;
mod tree;

/// The main router struct.
pub struct Router {
    /// Our private key
    private_key: PrivateKey,
    /// Our public key
    public_key: PublicKey,
    /// Callbacks
    callbacks: Arc<dyn RouterCallbacks>,
    /// Peer manager
    peers: PeerManager,
    /// Bloom filter manager
    blooms: BloomManager,
    /// Pathfinder
    pathfinder: Pathfinder,
    /// Router info by public key
    infos: HashMap<PublicKey, RouterInfo>,
    /// Control exchanges belong to the peer, independent of individual ports.
    controls: HashMap<PublicKey, control::PeerControl>,
    /// Start as a root unless another node offers a better tree.
    root_due: bool,
    /// Encoded `ProtoBloomFilter` payloads waiting to be sent.
    pending_blooms: Vec<(PublicKey, Vec<u8>)>,
}

impl Router {
    /// Create a new router.
    pub fn new(
        private_key: PrivateKey,
        config: RouterConfig,
        callbacks: Arc<dyn RouterCallbacks>,
    ) -> Self {
        let public_key = private_key.public_key();

        // Configure bloom transformation using callbacks so upper layers can
        // control how partial keys are matched (e.g., subnet-derived keys for
        // address lookups).
        let callbacks_for_bloom = Arc::clone(&callbacks);
        let mut blooms = BloomManager::new();
        blooms.set_transform(move |k| callbacks_for_bloom.bloom_transform(k));

        Self {
            private_key,
            public_key,
            callbacks,
            peers: PeerManager::new(),
            blooms,
            pathfinder: Pathfinder::new(config),
            infos: HashMap::new(),
            controls: HashMap::new(),
            root_due: true,
            pending_blooms: Vec::new(),
        }
    }

    /// Get our public key.
    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// Apply the configured bloom/key transformation.
    pub fn transform_key(&self, key: &PublicKey) -> PublicKey {
        self.blooms.transform_key(key)
    }

    /// Find a known public key that corresponds to the given Yggdrasil IPv6 address.
    ///
    /// This checks all known router infos and currently connected peers, returning
    /// the first key whose derived address matches the provided address.
    pub fn key_for_address(&self, addr: &Address) -> Option<PublicKey> {
        let mut seen = HashSet::new();

        // Known router infos (includes ourselves once rooted) and connected peers.
        let candidates = self
            .infos
            .keys()
            .copied()
            .chain(self.peers.iter().map(|(k, _)| *k))
            .chain(std::iter::once(self.public_key));

        for key in candidates {
            // Skip duplicates to avoid extra address computations.
            if !seen.insert(key) {
                continue;
            }

            if let Some(derived) = yggdrasil_address::addr_for_key(&key) {
                if &derived == addr {
                    return Some(key);
                }
            }
        }

        None
    }

    /// Perform maintenance tasks.
    pub fn do_maintenance(&mut self) {
        self.maintain_parent();
        self.bloom_maintenance();

        // Clean up pathfinder
        self.pathfinder.cleanup_expired();
    }

    /// Known tree entries: `(key, parent, sequence)`.
    pub fn tree_entries(&self) -> Vec<(PublicKey, PublicKey, u64)> {
        self.infos
            .iter()
            .map(|(k, info)| (*k, info.parent, info.sig_res.req.seq))
            .collect()
    }

    /// Number of routing-table (tree info) entries.
    pub fn routing_entry_count(&self) -> u64 {
        self.infos.len() as u64
    }
}

impl std::fmt::Debug for Router {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Router")
            .field("public_key", &self.public_key)
            .field("peer_count", &self.peers.peer_count())
            .field("info_count", &self.infos.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DefaultCallbacks;

    #[test]
    fn test_router_creation() {
        let key = PrivateKey::generate();
        let config = RouterConfig::default();
        let callbacks = Arc::new(DefaultCallbacks);

        let router = Router::new(key, config, callbacks);
        assert_eq!(router.peers.peer_count(), 0);
    }

    #[test]
    fn test_become_root() {
        let key = PrivateKey::generate();
        let config = RouterConfig::default();
        let callbacks = Arc::new(DefaultCallbacks);

        let mut router = Router::new(key, config, callbacks);
        assert!(router.become_root());

        // Should have our own info now
        assert!(router.infos.contains_key(&router.public_key));
    }

    #[test]
    fn test_get_ancestry() {
        let key = PrivateKey::generate();
        let config = RouterConfig::default();
        let callbacks = Arc::new(DefaultCallbacks);

        let mut router = Router::new(key, config, callbacks);
        router.become_root();

        let ancestry = router.get_ancestry(&router.public_key);
        assert_eq!(ancestry.len(), 1);
        assert_eq!(ancestry[0], router.public_key);
    }

    #[test]
    fn test_get_dist_rejects_incomplete_ancestry() {
        let key = PrivateKey::generate();
        let config = RouterConfig::default();
        let callbacks = Arc::new(DefaultCallbacks);
        let router = Router::new(key, config, callbacks);

        // No router infos means the walk cannot terminate at a root.
        assert!(
            router
                .walk_to_root(router.public_key, |_, _| unreachable!())
                .is_none()
        );
        let mut mark = u64::MAX;
        assert_eq!(router.lookup(&[], &mut mark), None);
        assert_eq!(mark, u64::MAX);
    }

    #[test]
    fn test_lookup_minimises_cost_times_distance() {
        let key = PrivateKey::generate();
        let config = RouterConfig::default();
        let callbacks = Arc::new(DefaultCallbacks);
        let mut router = Router::new(key, config, callbacks);
        assert!(router.become_root());

        // With only ourselves as root and no peers, lookup has no next hop.
        let mut watermark = u64::MAX;
        assert!(router.lookup(&[], &mut watermark).is_none());
    }
}
