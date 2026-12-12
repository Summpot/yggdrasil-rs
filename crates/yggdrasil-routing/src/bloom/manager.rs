//! Tree membership, split-horizon filter updates and multicast selection.
use super::{BLOOM_FILTER_U, RoutingBloom};
use crate::types::RouterInfo;
use std::collections::HashMap;
use yggdrasil_types::PublicKey;

/// Bloom filter information for a peer.
#[derive(Debug, Clone)]
pub struct BloomInfo {
    /// Filter we've sent to this peer
    pub send: RoutingBloom,
    /// Filter we've received from this peer
    pub recv: RoutingBloom,
    /// Sequence number for resending
    pub seq: u16,
    /// Whether this peer is on the spanning tree
    pub on_tree: bool,
    /// Whether we need to send zeros (filter updates)
    pub z_dirty: bool,
}

impl BloomInfo {
    pub(crate) fn matches(&self, transformed: &PublicKey) -> bool {
        self.on_tree && self.recv.test(transformed)
    }

    /// Save the filter for this neighbor. Hold removed bits for one
    /// additional round and remember whether that delayed any clears.
    fn update_send(&mut self, mut next: RoutingBloom, keep_ones: bool) -> bool {
        if keep_ones {
            self.z_dirty |= next.merge_bits(&self.send);
        } else {
            self.z_dirty = false;
        }
        if next == self.send {
            return false;
        }
        self.send = next;
        true
    }

    /// Create new bloom info for a peer.
    pub fn new() -> Self {
        Self {
            send: RoutingBloom::new(),
            recv: RoutingBloom::new(),
            seq: 0,
            on_tree: false,
            z_dirty: false,
        }
    }
}

impl Default for BloomInfo {
    fn default() -> Self {
        Self::new()
    }
}

/// Rebuild once per batch. A bit is safe to send back to a contributor
/// only if some other on-tree neighbor also supplied it.
#[derive(Default)]
struct TreeFilters {
    any: RoutingBloom,
    shared: RoutingBloom,
}

impl TreeFilters {
    fn include(&mut self, recv: &RoutingBloom) {
        for i in 0..BLOOM_FILTER_U {
            self.shared.words[i] |= self.any.words[i] & recv.words[i];
            self.any.words[i] |= recv.words[i];
        }
    }

    fn for_peer(&self, peer: &BloomInfo, local: &PublicKey) -> RoutingBloom {
        let mut next = self.any.clone();
        if peer.on_tree {
            for i in 0..BLOOM_FILTER_U {
                next.words[i] &= !peer.recv.words[i] | self.shared.words[i];
            }
        }
        next.add_key(local);
        next
    }
}

/// Manager for bloom filters.
pub struct BloomManager {
    /// Bloom info per peer
    blooms: HashMap<PublicKey, BloomInfo>,
    /// Transform function for keys
    transform: Box<dyn Fn(&PublicKey) -> PublicKey + Send + Sync>,
}

impl BloomManager {
    /// Create a new bloom manager.
    pub fn new() -> Self {
        Self {
            blooms: HashMap::new(),
            transform: Box::new(|k| *k),
        }
    }

    /// Set the key transform function.
    pub fn set_transform<F>(&mut self, transform: F)
    where
        F: Fn(&PublicKey) -> PublicKey + Send + Sync + 'static,
    {
        self.transform = Box::new(transform);
    }

    /// Transform a key using the configured transform.
    pub fn transform_key(&self, key: &PublicKey) -> PublicKey {
        (self.transform)(key)
    }

    /// Add info for a peer.
    pub fn add_peer(&mut self, key: PublicKey) {
        self.blooms.insert(key, BloomInfo::new());
    }

    /// Remove info for a peer.
    pub fn remove_peer(&mut self, key: &PublicKey) {
        self.blooms.remove(key);
    }

    /// Get info for a peer.
    pub fn get(&self, key: &PublicKey) -> Option<&BloomInfo> {
        self.blooms.get(key)
    }

    /// Get mutable info for a peer.
    pub fn get_mut(&mut self, key: &PublicKey) -> Option<&mut BloomInfo> {
        self.blooms.get_mut(key)
    }

    /// Check if a peer is on the tree.
    pub fn is_on_tree(&self, key: &PublicKey) -> bool {
        self.blooms.get(key).is_some_and(|b| b.on_tree)
    }

    /// Iterate over all peers.
    pub fn iter(&self) -> impl Iterator<Item = (&PublicKey, &BloomInfo)> {
        self.blooms.iter()
    }

    /// Iterate mutably over all peers.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (&PublicKey, &mut BloomInfo)> {
        self.blooms.iter_mut()
    }

    /// Store an inbound bloom received from `from`.
    pub fn handle_bloom(&mut self, from: &PublicKey, bloom: RoutingBloom) {
        if let Some(info) = self.blooms.get_mut(from) {
            info.recv = bloom;
        }
    }

    /// Mark `key` as on/off the spanning tree (tests and explicit overrides).
    pub fn set_on_tree(&mut self, key: &PublicKey, on_tree: bool) {
        if let Some(info) = self.blooms.get_mut(key) {
            info.on_tree = on_tree;
        }
    }

    /// Recompute `on_tree` from router infos. Returns empty blooms to send to
    /// peers that just dropped off the tree.
    pub fn fix_on_tree(
        &mut self,
        self_key: &PublicKey,
        infos: &HashMap<PublicKey, RouterInfo>,
    ) -> Vec<(PublicKey, RoutingBloom)> {
        let Some(self_info) = infos.get(self_key) else {
            return Vec::new();
        };
        let mut dropped = Vec::new();
        for (&key, peer) in &mut self.blooms {
            let on_tree = self_info.parent == key
                || infos.get(&key).is_some_and(|info| info.parent == *self_key);
            if peer.on_tree && !on_tree {
                peer.send.clear();
                dropped.push((key, RoutingBloom::new()));
            }
            peer.on_tree = on_tree;
        }
        dropped
    }

    fn tree_filters(&self) -> TreeFilters {
        let mut filters = TreeFilters::default();
        for peer in self.blooms.values().filter(|p| p.on_tree) {
            filters.include(&peer.recv);
        }
        filters
    }

    /// Build the bloom we should send to `key`.
    ///
    /// Unions on-tree recv filters (except `key`) plus our own transformed key.
    /// `keep_ones` preserves previously sent 1-bits and sets `z_dirty` when
    /// extra 1s are kept.
    pub fn get_bloom_for(
        &mut self,
        self_key: &PublicKey,
        key: &PublicKey,
        keep_ones: bool,
    ) -> Option<(RoutingBloom, bool)> {
        let peer = self.blooms.get(key)?;
        let next = self
            .tree_filters()
            .for_peer(peer, &self.transform_key(self_key));
        let peer = self.blooms.get_mut(key)?;
        let changed = peer.update_send(next, keep_ones);
        Some((peer.send.clone(), changed))
    }

    /// Re-send changed filters and refresh unchanged ones every 3600 rounds.
    pub fn send_all_blooms(&mut self, self_key: &PublicKey) -> Vec<(PublicKey, RoutingBloom)> {
        let filters = self.tree_filters();
        let mut out = Vec::new();
        for (&key, peer) in &mut self.blooms {
            if !peer.on_tree {
                continue;
            }
            let next = filters.for_peer(peer, &(self.transform)(self_key));
            let changed = peer.update_send(next, !peer.z_dirty);
            peer.seq = peer.seq.saturating_add(1);
            if changed || peer.seq >= 3600 {
                out.push((key, peer.send.clone()));
                peer.seq = 0;
            }
        }
        out
    }

    /// On-tree peers whose recv filter says they might care about `dest`.
    pub fn multicast_peers(&self, from: &PublicKey, dest: &PublicKey) -> Vec<PublicKey> {
        let xform = self.transform_key(dest);
        self.blooms
            .iter()
            .filter_map(|(key, peer)| (key != from && peer.matches(&xform)).then_some(*key))
            .collect()
    }
}

impl Default for BloomManager {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for BloomManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BloomManager")
            .field("peer_count", &self.blooms.len())
            .finish()
    }
}
