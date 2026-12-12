//! Bloom filter implementation for multicast routing.
//!
//! Layout and hashing match ironwood / bits-and-blooms bloom v3: 8192 bits,
//! 8 hashes, 128 little-endian `u64` words. Merge is a bitwise OR of those
//! words. The wire format uses flags0 (all-zero chunks) / flags1 (all-ones
//! chunks) plus remaining words as big-endian `u64`s.

use yggdrasil_types::{PublicKey, WireError};
use yggdrasil_wire::{WireDecode, WireEncode, chop_bytes, chop_slice};

mod hash;
mod manager;
pub use manager::{BloomInfo, BloomManager};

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

fn flag(index: usize) -> (usize, u8) {
    (index / 8, 0x80 >> (index % 8))
}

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
        for (index, mask) in hash::positions(data) {
            self.words[index] |= mask;
        }
    }

    /// Check if a key might be in the filter.
    pub fn test(&self, key: &PublicKey) -> bool {
        self.test_bytes(key.as_bytes())
    }

    /// Check if a byte slice might be in the filter.
    pub fn test_bytes(&self, data: &[u8]) -> bool {
        hash::positions(data).all(|(index, mask)| self.words[index] & mask != 0)
    }

    /// Merge another bloom filter into this one (bitwise OR of the bitset).
    pub fn merge(&mut self, other: &RoutingBloom) {
        self.merge_bits(other);
    }

    fn merge_bits(&mut self, other: &Self) -> bool {
        let mut changed = false;
        for (dst, src) in self.words.iter_mut().zip(&other.words) {
            changed |= *src & !*dst != 0;
            *dst |= *src;
        }
        changed
    }

    /// True when every word matches.
    pub fn equal(&self, other: &RoutingBloom) -> bool {
        self.words == other.words
    }

    /// Clear the filter.
    pub fn clear(&mut self) {
        self.words = [0u64; BLOOM_FILTER_U];
    }

    fn encoded_len(&self) -> usize {
        let literals = self
            .words
            .iter()
            .filter(|&&word| word != 0 && word != u64::MAX)
            .count();
        2 * BLOOM_FILTER_F + literals * size_of::<u64>()
    }

    /// Append the two flag arrays followed by big-endian literal words.
    pub fn encode_to(&self, out: &mut Vec<u8>) {
        let start = out.len();
        out.reserve(self.encoded_len());
        out.resize(start + 2 * BLOOM_FILTER_F, 0);
        for (index, &word) in self.words.iter().enumerate() {
            let (byte, mask) = flag(index);
            match word {
                0 => out[start + byte] |= mask,
                u64::MAX => out[start + BLOOM_FILTER_F + byte] |= mask,
                _ => out.extend_from_slice(&word.to_be_bytes()),
            }
        }
    }

    /// Decode one filter, leaving any following fields for the caller.
    pub fn decode_from(data: &mut &[u8]) -> Result<Self, WireError> {
        let zeros = chop_bytes(data, BLOOM_FILTER_F).ok_or(WireError::Decode)?;
        let ones = chop_bytes(data, BLOOM_FILTER_F).ok_or(WireError::Decode)?;
        let mut filter = Self::new();
        for (index, word) in filter.words.iter_mut().enumerate() {
            let (byte, mask) = flag(index);
            *word = match (zeros[byte] & mask != 0, ones[byte] & mask != 0) {
                (true, true) => return Err(WireError::Decode),
                (true, false) => 0,
                (false, true) => u64::MAX,
                (false, false) => {
                    let mut literal = [0; size_of::<u64>()];
                    if !chop_slice(&mut literal, data) {
                        return Err(WireError::Decode);
                    }
                    u64::from_be_bytes(literal)
                }
            };
        }
        Ok(filter)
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
        self.bloom.encoded_len()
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
