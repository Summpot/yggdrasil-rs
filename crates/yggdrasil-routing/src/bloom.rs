//! Bloom filter implementation for multicast routing.
//!
//! Layout and hashing match ironwood / bits-and-blooms bloom v3: 8192 bits,
//! 8 hashes, 128 little-endian `u64` words. Merge is a bitwise OR of those
//! words. The wire format uses flags0 (all-zero chunks) / flags1 (all-ones
//! chunks) plus remaining words as big-endian `u64`s.

use std::collections::HashMap;

use yggdrasil_types::{PublicKey, WireError, sizes::PUBLIC_KEY_SIZE};
use yggdrasil_wire::{WireDecode, WireEncode, chop_slice};

use crate::types::RouterInfo;

/// Number of bytes used for flags in the wire format (`U / 8`).
pub const BLOOM_FILTER_F: usize = 16;
/// Number of `u64`s in the backing array.
pub const BLOOM_FILTER_U: usize = BLOOM_FILTER_F * 8;
/// Number of bytes in the backing array.
pub const BLOOM_FILTER_B: usize = BLOOM_FILTER_U * 8;
/// Number of bits in the filter.
pub const BLOOM_FILTER_M: usize = BLOOM_FILTER_B * 8;
/// Number of hash functions per inserted key.
pub const BLOOM_FILTER_K: u32 = 8;

/// A bloom filter for routing, stored as an explicit 128-word bitset.
#[derive(Clone, PartialEq, Eq)]
pub struct RoutingBloom {
    words: [u64; BLOOM_FILTER_U],
}

impl RoutingBloom {
    /// Create a new empty bloom filter.
    pub fn new() -> Self {
        Self {
            words: [0u64; BLOOM_FILTER_U],
        }
    }

    /// Reconstruct from a 128-word backing array (ironwood `bfilter.From`).
    pub fn from_words(words: [u64; BLOOM_FILTER_U]) -> Self {
        Self { words }
    }

    /// Backing words (little-endian bit order within each word).
    pub fn words(&self) -> &[u64; BLOOM_FILTER_U] {
        &self.words
    }

    /// Add a public key to the filter.
    pub fn add_key(&mut self, key: &PublicKey) {
        self.add_bytes(key.as_bytes());
    }

    /// Add an arbitrary byte slice using the bits-and-blooms location scheme.
    pub fn add_bytes(&mut self, data: &[u8]) {
        let h = murmur3::base_hashes(data);
        for i in 0..BLOOM_FILTER_K {
            self.set_bit(location(h, i) % BLOOM_FILTER_M as u64);
        }
    }

    /// Check if a key might be in the filter.
    pub fn test(&self, key: &PublicKey) -> bool {
        self.test_bytes(key.as_bytes())
    }

    /// Check if a byte slice might be in the filter.
    pub fn test_bytes(&self, data: &[u8]) -> bool {
        let h = murmur3::base_hashes(data);
        for i in 0..BLOOM_FILTER_K {
            if !self.get_bit(location(h, i) % BLOOM_FILTER_M as u64) {
                return false;
            }
        }
        true
    }

    /// Merge another bloom filter into this one (bitwise OR of the bitset).
    pub fn merge(&mut self, other: &RoutingBloom) {
        for (dst, src) in self.words.iter_mut().zip(other.words.iter()) {
            *dst |= *src;
        }
    }

    /// True when every word matches.
    pub fn equal(&self, other: &RoutingBloom) -> bool {
        self.words == other.words
    }

    /// Clear the filter.
    pub fn clear(&mut self) {
        self.words = [0u64; BLOOM_FILTER_U];
    }

    fn set_bit(&mut self, bit: u64) {
        let idx = (bit / 64) as usize;
        let mask = 1u64 << (bit % 64);
        self.words[idx] |= mask;
    }

    fn get_bit(&self, bit: u64) -> bool {
        let idx = (bit / 64) as usize;
        let mask = 1u64 << (bit % 64);
        self.words[idx] & mask != 0
    }

    /// Encode to the ironwood wire format (flags0, flags1, remaining words).
    pub fn encode_to(&self, out: &mut Vec<u8>) {
        let mut flags0 = [0u8; BLOOM_FILTER_F];
        let mut flags1 = [0u8; BLOOM_FILTER_F];
        let mut keep = Vec::new();
        for (idx, u) in self.words.iter().enumerate() {
            if *u == 0 {
                flags0[idx / 8] |= 0x80 >> (idx % 8);
            } else if *u == u64::MAX {
                flags1[idx / 8] |= 0x80 >> (idx % 8);
            } else {
                keep.push(*u);
            }
        }
        out.extend_from_slice(&flags0);
        out.extend_from_slice(&flags1);
        for u in keep {
            out.extend_from_slice(&u.to_be_bytes());
        }
    }

    /// Decode a complete bloom payload (flags plus remaining words).
    pub fn decode_from(data: &mut &[u8]) -> Result<Self, WireError> {
        let mut flags0 = [0u8; BLOOM_FILTER_F];
        let mut flags1 = [0u8; BLOOM_FILTER_F];
        if !chop_slice(&mut flags0, data) {
            return Err(WireError::Decode);
        }
        if !chop_slice(&mut flags1, data) {
            return Err(WireError::Decode);
        }

        let mut words = [0u64; BLOOM_FILTER_U];
        for idx in 0..BLOOM_FILTER_U {
            let flag0 = flags0[idx / 8] & (0x80 >> (idx % 8));
            let flag1 = flags1[idx / 8] & (0x80 >> (idx % 8));
            if flag0 != 0 && flag1 != 0 {
                return Err(WireError::Decode);
            } else if flag0 != 0 {
                words[idx] = 0;
            } else if flag1 != 0 {
                words[idx] = u64::MAX;
            } else if data.len() >= 8 {
                let mut buf = [0u8; 8];
                buf.copy_from_slice(&data[..8]);
                words[idx] = u64::from_be_bytes(buf);
                *data = &data[8..];
            } else {
                return Err(WireError::Decode);
            }
        }
        Ok(Self { words })
    }
}

impl Default for RoutingBloom {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for RoutingBloom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let set = self.words.iter().filter(|w| **w != 0).count();
        write!(f, "RoutingBloom {{ nonzero_words: {set} }}")
    }
}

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
        self.blooms.get(key).map(|b| b.on_tree).unwrap_or(false)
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
        let keys: Vec<PublicKey> = self.blooms.keys().copied().collect();
        for pk in keys {
            let was_on = self.blooms.get(&pk).map(|b| b.on_tree).unwrap_or(false);
            let mut on_tree = false;
            if self_info.parent == pk {
                on_tree = true;
            } else if let Some(info) = infos.get(&pk) {
                if info.parent == *self_key {
                    on_tree = true;
                }
            }
            if let Some(pbi) = self.blooms.get_mut(&pk) {
                pbi.on_tree = on_tree;
                if was_on && !on_tree {
                    pbi.send = RoutingBloom::new();
                    dropped.push((pk, pbi.send.clone()));
                }
            }
        }
        dropped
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
        if !self.blooms.contains_key(key) {
            return None;
        }

        let mut b = RoutingBloom::new();
        let xform = self.transform_key(self_key);
        b.add_key(&xform);

        let others: Vec<PublicKey> = self
            .blooms
            .iter()
            .filter(|(k, pbi)| pbi.on_tree && *k != key)
            .map(|(k, _)| *k)
            .collect();
        for k in others {
            if let Some(recv) = self.blooms.get(&k).map(|p| p.recv.clone()) {
                b.merge(&recv);
            }
        }

        let pbi = self.blooms.get_mut(key)?;
        if keep_ones {
            if !pbi.z_dirty {
                let before = b.clone();
                b.merge(&pbi.send);
                if !b.equal(&before) {
                    pbi.z_dirty = true;
                }
            } else {
                b.merge(&pbi.send);
            }
        } else {
            pbi.z_dirty = false;
        }

        let is_new = !b.equal(&pbi.send);
        if is_new {
            pbi.send = b.clone();
        } else {
            b = pbi.send.clone();
        }
        Some((b, is_new))
    }

    /// Re-send dirty (or hourly) blooms to on-tree peers.
    ///
    /// Returns `(peer, bloom)` pairs that should go out as `ProtoBloomFilter`.
    pub fn send_all_blooms(&mut self, self_key: &PublicKey) -> Vec<(PublicKey, RoutingBloom)> {
        let keys: Vec<PublicKey> = self
            .blooms
            .iter()
            .filter(|(_, pbi)| pbi.on_tree)
            .map(|(k, _)| *k)
            .collect();
        let mut out = Vec::new();
        for k in keys {
            let keep_ones = self
                .blooms
                .get(&k)
                .map(|p| !p.z_dirty)
                .unwrap_or(true);
            let Some((b, is_new)) = self.get_bloom_for(self_key, &k, keep_ones) else {
                continue;
            };
            if let Some(pbi) = self.blooms.get_mut(&k) {
                pbi.seq = pbi.seq.saturating_add(1);
                if is_new || pbi.seq >= 3600 {
                    out.push((k, b));
                    pbi.seq = 0;
                }
            }
        }
        out
    }

    /// On-tree peers whose recv filter says they might care about `dest`.
    pub fn multicast_peers(&self, from: &PublicKey, dest: &PublicKey) -> Vec<PublicKey> {
        let xform = self.transform_key(dest);
        self.blooms
            .iter()
            .filter_map(|(k, pbi)| {
                if !pbi.on_tree || k == from {
                    return None;
                }
                if pbi.recv.test(&xform) {
                    Some(*k)
                } else {
                    None
                }
            })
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

/// Wire-encodable bloom filter for network transmission.
#[derive(Debug, Clone)]
pub struct WireBloom {
    bloom: RoutingBloom,
}

impl WireBloom {
    /// Create from a routing bloom.
    pub fn from_bloom(bloom: &RoutingBloom) -> Self {
        Self {
            bloom: bloom.clone(),
        }
    }

    /// Convert to a routing bloom.
    pub fn to_bloom(&self) -> Result<RoutingBloom, WireError> {
        Ok(self.bloom.clone())
    }
}

impl WireEncode for WireBloom {
    fn wire_size(&self) -> usize {
        let mut size = BLOOM_FILTER_F * 2;
        for u in self.bloom.words.iter() {
            if *u != 0 && *u != u64::MAX {
                size += 8;
            }
        }
        size
    }

    fn wire_encode(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        self.bloom.encode_to(out);
        Ok(())
    }
}

impl WireDecode for WireBloom {
    fn wire_decode(data: &mut &[u8]) -> Result<Self, WireError> {
        let bloom = RoutingBloom::decode_from(data)?;
        Ok(Self { bloom })
    }
}

/// bits-and-blooms location: `h[i%2] + i * h[2 + (((i + i%2) % 4) / 2)]`.
fn location(h: [u64; 4], i: u32) -> u64 {
    let ii = i as u64;
    let mixed = h[2 + ((((ii + (ii % 2)) % 4) / 2) as usize)];
    h[(ii % 2) as usize].wrapping_add(ii.wrapping_mul(mixed))
}

/// Murmur3-128 matching bits-and-blooms/bloom v3 (`digest128`).
mod murmur3 {
    const C1: u64 = 0x87c37b91114253d5;
    const C2: u64 = 0x4cf5ad432745937f;
    const BLOCK: usize = 16;

    struct Digest128 {
        h1: u64,
        h2: u64,
    }

    impl Digest128 {
        fn bmix_words(&mut self, mut k1: u64, mut k2: u64) {
            k1 = k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
            self.h1 ^= k1;
            self.h1 = self
                .h1
                .rotate_left(27)
                .wrapping_add(self.h2)
                .wrapping_mul(5)
                .wrapping_add(0x52dce729);

            k2 = k2.wrapping_mul(C2).rotate_left(33).wrapping_mul(C1);
            self.h2 ^= k2;
            self.h2 = self
                .h2
                .rotate_left(31)
                .wrapping_add(self.h1)
                .wrapping_mul(5)
                .wrapping_add(0x38495ab5);
        }

        fn bmix(&mut self, p: &[u8]) {
            let nblocks = p.len() / BLOCK;
            for i in 0..nblocks {
                let off = i * BLOCK;
                let k1 = u64::from_le_bytes(p[off..off + 8].try_into().unwrap());
                let k2 = u64::from_le_bytes(p[off + 8..off + 16].try_into().unwrap());
                self.bmix_words(k1, k2);
            }
        }

        fn sum128(&self, pad_tail: bool, length: u64, tail: &[u8]) -> (u64, u64) {
            let mut h1 = self.h1;
            let mut h2 = self.h2;
            let mut k1 = 0u64;
            let mut k2 = 0u64;

            if pad_tail {
                match (tail.len() + 1) & 15 {
                    15 => k2 ^= 1 << 48,
                    14 => k2 ^= 1 << 40,
                    13 => k2 ^= 1 << 32,
                    12 => k2 ^= 1 << 24,
                    11 => k2 ^= 1 << 16,
                    10 => k2 ^= 1 << 8,
                    9 => {
                        k2 ^= 1;
                        k2 = k2.wrapping_mul(C2).rotate_left(33).wrapping_mul(C1);
                        h2 ^= k2;
                    }
                    8 => k1 ^= 1 << 56,
                    7 => k1 ^= 1 << 48,
                    6 => k1 ^= 1 << 40,
                    5 => k1 ^= 1 << 32,
                    4 => k1 ^= 1 << 24,
                    3 => k1 ^= 1 << 16,
                    2 => k1 ^= 1 << 8,
                    1 => {
                        k1 ^= 1;
                        k1 = k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
                        h1 ^= k1;
                    }
                    _ => {}
                }
            }

            match tail.len() & 15 {
                15 => {
                    k2 ^= (tail[14] as u64) << 48;
                    k2 ^= (tail[13] as u64) << 40;
                    k2 ^= (tail[12] as u64) << 32;
                    k2 ^= (tail[11] as u64) << 24;
                    k2 ^= (tail[10] as u64) << 16;
                    k2 ^= (tail[9] as u64) << 8;
                    k2 ^= tail[8] as u64;
                    k2 = k2.wrapping_mul(C2).rotate_left(33).wrapping_mul(C1);
                    h2 ^= k2;
                    k1 ^= (tail[7] as u64) << 56;
                    k1 ^= (tail[6] as u64) << 48;
                    k1 ^= (tail[5] as u64) << 40;
                    k1 ^= (tail[4] as u64) << 32;
                    k1 ^= (tail[3] as u64) << 24;
                    k1 ^= (tail[2] as u64) << 16;
                    k1 ^= (tail[1] as u64) << 8;
                    k1 ^= tail[0] as u64;
                    k1 = k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
                    h1 ^= k1;
                }
                14 => {
                    k2 ^= (tail[13] as u64) << 40;
                    k2 ^= (tail[12] as u64) << 32;
                    k2 ^= (tail[11] as u64) << 24;
                    k2 ^= (tail[10] as u64) << 16;
                    k2 ^= (tail[9] as u64) << 8;
                    k2 ^= tail[8] as u64;
                    k2 = k2.wrapping_mul(C2).rotate_left(33).wrapping_mul(C1);
                    h2 ^= k2;
                    k1 ^= (tail[7] as u64) << 56;
                    k1 ^= (tail[6] as u64) << 48;
                    k1 ^= (tail[5] as u64) << 40;
                    k1 ^= (tail[4] as u64) << 32;
                    k1 ^= (tail[3] as u64) << 24;
                    k1 ^= (tail[2] as u64) << 16;
                    k1 ^= (tail[1] as u64) << 8;
                    k1 ^= tail[0] as u64;
                    k1 = k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
                    h1 ^= k1;
                }
                13 => {
                    k2 ^= (tail[12] as u64) << 32;
                    k2 ^= (tail[11] as u64) << 24;
                    k2 ^= (tail[10] as u64) << 16;
                    k2 ^= (tail[9] as u64) << 8;
                    k2 ^= tail[8] as u64;
                    k2 = k2.wrapping_mul(C2).rotate_left(33).wrapping_mul(C1);
                    h2 ^= k2;
                    k1 ^= (tail[7] as u64) << 56;
                    k1 ^= (tail[6] as u64) << 48;
                    k1 ^= (tail[5] as u64) << 40;
                    k1 ^= (tail[4] as u64) << 32;
                    k1 ^= (tail[3] as u64) << 24;
                    k1 ^= (tail[2] as u64) << 16;
                    k1 ^= (tail[1] as u64) << 8;
                    k1 ^= tail[0] as u64;
                    k1 = k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
                    h1 ^= k1;
                }
                12 => {
                    k2 ^= (tail[11] as u64) << 24;
                    k2 ^= (tail[10] as u64) << 16;
                    k2 ^= (tail[9] as u64) << 8;
                    k2 ^= tail[8] as u64;
                    k2 = k2.wrapping_mul(C2).rotate_left(33).wrapping_mul(C1);
                    h2 ^= k2;
                    k1 ^= (tail[7] as u64) << 56;
                    k1 ^= (tail[6] as u64) << 48;
                    k1 ^= (tail[5] as u64) << 40;
                    k1 ^= (tail[4] as u64) << 32;
                    k1 ^= (tail[3] as u64) << 24;
                    k1 ^= (tail[2] as u64) << 16;
                    k1 ^= (tail[1] as u64) << 8;
                    k1 ^= tail[0] as u64;
                    k1 = k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
                    h1 ^= k1;
                }
                11 => {
                    k2 ^= (tail[10] as u64) << 16;
                    k2 ^= (tail[9] as u64) << 8;
                    k2 ^= tail[8] as u64;
                    k2 = k2.wrapping_mul(C2).rotate_left(33).wrapping_mul(C1);
                    h2 ^= k2;
                    k1 ^= (tail[7] as u64) << 56;
                    k1 ^= (tail[6] as u64) << 48;
                    k1 ^= (tail[5] as u64) << 40;
                    k1 ^= (tail[4] as u64) << 32;
                    k1 ^= (tail[3] as u64) << 24;
                    k1 ^= (tail[2] as u64) << 16;
                    k1 ^= (tail[1] as u64) << 8;
                    k1 ^= tail[0] as u64;
                    k1 = k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
                    h1 ^= k1;
                }
                10 => {
                    k2 ^= (tail[9] as u64) << 8;
                    k2 ^= tail[8] as u64;
                    k2 = k2.wrapping_mul(C2).rotate_left(33).wrapping_mul(C1);
                    h2 ^= k2;
                    k1 ^= (tail[7] as u64) << 56;
                    k1 ^= (tail[6] as u64) << 48;
                    k1 ^= (tail[5] as u64) << 40;
                    k1 ^= (tail[4] as u64) << 32;
                    k1 ^= (tail[3] as u64) << 24;
                    k1 ^= (tail[2] as u64) << 16;
                    k1 ^= (tail[1] as u64) << 8;
                    k1 ^= tail[0] as u64;
                    k1 = k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
                    h1 ^= k1;
                }
                9 => {
                    k2 ^= tail[8] as u64;
                    k2 = k2.wrapping_mul(C2).rotate_left(33).wrapping_mul(C1);
                    h2 ^= k2;
                    k1 ^= (tail[7] as u64) << 56;
                    k1 ^= (tail[6] as u64) << 48;
                    k1 ^= (tail[5] as u64) << 40;
                    k1 ^= (tail[4] as u64) << 32;
                    k1 ^= (tail[3] as u64) << 24;
                    k1 ^= (tail[2] as u64) << 16;
                    k1 ^= (tail[1] as u64) << 8;
                    k1 ^= tail[0] as u64;
                    k1 = k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
                    h1 ^= k1;
                }
                8 => {
                    k1 ^= (tail[7] as u64) << 56;
                    k1 ^= (tail[6] as u64) << 48;
                    k1 ^= (tail[5] as u64) << 40;
                    k1 ^= (tail[4] as u64) << 32;
                    k1 ^= (tail[3] as u64) << 24;
                    k1 ^= (tail[2] as u64) << 16;
                    k1 ^= (tail[1] as u64) << 8;
                    k1 ^= tail[0] as u64;
                    k1 = k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
                    h1 ^= k1;
                }
                7 => {
                    k1 ^= (tail[6] as u64) << 48;
                    k1 ^= (tail[5] as u64) << 40;
                    k1 ^= (tail[4] as u64) << 32;
                    k1 ^= (tail[3] as u64) << 24;
                    k1 ^= (tail[2] as u64) << 16;
                    k1 ^= (tail[1] as u64) << 8;
                    k1 ^= tail[0] as u64;
                    k1 = k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
                    h1 ^= k1;
                }
                6 => {
                    k1 ^= (tail[5] as u64) << 40;
                    k1 ^= (tail[4] as u64) << 32;
                    k1 ^= (tail[3] as u64) << 24;
                    k1 ^= (tail[2] as u64) << 16;
                    k1 ^= (tail[1] as u64) << 8;
                    k1 ^= tail[0] as u64;
                    k1 = k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
                    h1 ^= k1;
                }
                5 => {
                    k1 ^= (tail[4] as u64) << 32;
                    k1 ^= (tail[3] as u64) << 24;
                    k1 ^= (tail[2] as u64) << 16;
                    k1 ^= (tail[1] as u64) << 8;
                    k1 ^= tail[0] as u64;
                    k1 = k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
                    h1 ^= k1;
                }
                4 => {
                    k1 ^= (tail[3] as u64) << 24;
                    k1 ^= (tail[2] as u64) << 16;
                    k1 ^= (tail[1] as u64) << 8;
                    k1 ^= tail[0] as u64;
                    k1 = k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
                    h1 ^= k1;
                }
                3 => {
                    k1 ^= (tail[2] as u64) << 16;
                    k1 ^= (tail[1] as u64) << 8;
                    k1 ^= tail[0] as u64;
                    k1 = k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
                    h1 ^= k1;
                }
                2 => {
                    k1 ^= (tail[1] as u64) << 8;
                    k1 ^= tail[0] as u64;
                    k1 = k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
                    h1 ^= k1;
                }
                1 => {
                    k1 ^= tail[0] as u64;
                    k1 = k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
                    h1 ^= k1;
                }
                _ => {}
            }

            h1 ^= length;
            h2 ^= length;
            h1 = h1.wrapping_add(h2);
            h2 = h2.wrapping_add(h1);
            h1 = fmix64(h1);
            h2 = fmix64(h2);
            h1 = h1.wrapping_add(h2);
            h2 = h2.wrapping_add(h1);
            (h1, h2)
        }
    }

    fn fmix64(mut k: u64) -> u64 {
        k ^= k >> 33;
        k = k.wrapping_mul(0xff51afd7ed558ccd);
        k ^= k >> 33;
        k = k.wrapping_mul(0xc4ceb9fe1a85ec53);
        k ^= k >> 33;
        k
    }

    pub fn base_hashes(data: &[u8]) -> [u64; 4] {
        let mut d = Digest128 { h1: 0, h2: 0 };
        d.bmix(data);
        let length = data.len();
        let tail_length = length % BLOCK;
        let tail = &data[length - tail_length..];
        let (hash1, hash2) = d.sum128(false, length as u64, tail);
        let (hash3, hash4) = if tail_length + 1 == BLOCK {
            let word1 = u64::from_le_bytes(tail[..8].try_into().unwrap());
            let mut word2 = u32::from_le_bytes(tail[8..12].try_into().unwrap()) as u64;
            word2 |= (tail[12] as u64) << 32;
            word2 |= (tail[13] as u64) << 40;
            word2 |= (tail[14] as u64) << 48;
            word2 |= 1u64 << 56;
            d.bmix_words(word1, word2);
            d.sum128(false, (length + 1) as u64, &[])
        } else {
            d.sum128(true, (length + 1) as u64, tail)
        };
        [hash1, hash2, hash3, hash4]
    }
}

// Silence unused import of PUBLIC_KEY_SIZE if hashing uses as_bytes only.
#[allow(dead_code)]
const _PUBLIC_KEY_SIZE: usize = PUBLIC_KEY_SIZE;

#[cfg(test)]
mod tests {
    use super::*;
    use yggdrasil_wire::WireDecode;

    #[test]
    fn test_bloom_basic() {
        let mut bloom = RoutingBloom::new();
        let key = PublicKey::from([1u8; 32]);

        assert!(!bloom.test(&key));
        bloom.add_key(&key);
        assert!(bloom.test(&key));
    }

    #[test]
    fn test_bloom_merge_unions_distinct_keys() {
        let key_a = PublicKey::from([1u8; 32]);
        let key_b = PublicKey::from([2u8; 32]);
        let mut a = RoutingBloom::new();
        let mut b = RoutingBloom::new();
        a.add_key(&key_a);
        b.add_key(&key_b);
        assert!(a.test(&key_a));
        assert!(!a.test(&key_b));
        assert!(b.test(&key_b));
        assert!(!b.test(&key_a));

        a.merge(&b);
        assert!(a.test(&key_a), "merge must keep original keys");
        assert!(a.test(&key_b), "merge must be a bitwise union");
        // Other remains unchanged.
        assert!(!b.test(&key_a));
    }

    #[test]
    fn test_wire_roundtrip_preserves_bits() {
        let mut bloom = RoutingBloom::new();
        bloom.add_key(&PublicKey::from([9u8; 32]));
        bloom.add_key(&PublicKey::from([7u8; 32]));
        let wire = WireBloom::from_bloom(&bloom);
        let mut encoded = Vec::new();
        wire.wire_encode(&mut encoded).unwrap();
        assert_eq!(encoded.len(), wire.wire_size());

        let mut slice = encoded.as_slice();
        let decoded = WireBloom::wire_decode(&mut slice).unwrap();
        assert!(slice.is_empty());
        let restored = decoded.to_bloom().unwrap();
        assert!(restored.equal(&bloom));
        assert!(restored.test(&PublicKey::from([9u8; 32])));
        assert!(restored.test(&PublicKey::from([7u8; 32])));
    }

    #[test]
    fn test_bloom_info() {
        let info = BloomInfo::new();
        assert!(!info.on_tree);
        assert!(!info.z_dirty);
    }

    #[test]
    fn test_bloom_manager() {
        let mut manager = BloomManager::new();
        let key = PublicKey::from([2u8; 32]);

        manager.add_peer(key);
        assert!(manager.get(&key).is_some());

        manager.remove_peer(&key);
        assert!(manager.get(&key).is_none());
    }

    #[test]
    fn test_handle_bloom_stores_recv() {
        let mut manager = BloomManager::new();
        let peer = PublicKey::from([3u8; 32]);
        let dest = PublicKey::from([4u8; 32]);
        manager.add_peer(peer);
        let mut incoming = RoutingBloom::new();
        incoming.add_key(&dest);
        manager.handle_bloom(&peer, incoming);
        assert!(manager.get(&peer).unwrap().recv.test(&dest));
    }
}
