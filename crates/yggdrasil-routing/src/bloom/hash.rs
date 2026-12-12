//! Murmur3 x64/128 as used by bits-and-blooms v3. The two digests
//! cover the input and the input with one extra byte of value 1.
use super::{BLOOM_FILTER_K, BLOOM_FILTER_M};

const BLOCK: usize = 16;
const C1: u64 = 0x87c37b91114253d5;
const C2: u64 = 0x4cf5ad432745937f;

fn mix_first(k: u64) -> u64 {
    k.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2)
}

fn mix_second(k: u64) -> u64 {
    k.wrapping_mul(C2).rotate_left(33).wrapping_mul(C1)
}

fn fmix64(mut k: u64) -> u64 {
    k ^= k >> 33;
    k = k.wrapping_mul(0xff51afd7ed558ccd);
    k ^= k >> 33;
    k = k.wrapping_mul(0xc4ceb9fe1a85ec53);
    k ^= k >> 33;
    k
}

fn words(block: &[u8]) -> (u64, u64) {
    let (lo, hi) = block.split_at(8);
    (
        u64::from_le_bytes(lo.try_into().unwrap()),
        u64::from_le_bytes(hi.try_into().unwrap()),
    )
}

#[derive(Default)]
struct Digest {
    h1: u64,
    h2: u64,
}

impl Digest {
    fn block(&mut self, block: &[u8]) {
        let (k1, k2) = words(block);
        self.h1 ^= mix_first(k1);
        self.h1 = self
            .h1
            .rotate_left(27)
            .wrapping_add(self.h2)
            .wrapping_mul(5)
            .wrapping_add(0x52dce729);
        self.h2 ^= mix_second(k2);
        self.h2 = self
            .h2
            .rotate_left(31)
            .wrapping_add(self.h1)
            .wrapping_mul(5)
            .wrapping_add(0x38495ab5);
    }

    fn finish(&self, length: u64, tail: &[u8; BLOCK]) -> (u64, u64) {
        let (k1, k2) = words(tail);
        let mut h1 = self.h1 ^ mix_first(k1) ^ length;
        let mut h2 = self.h2 ^ mix_second(k2) ^ length;
        h1 = h1.wrapping_add(h2);
        h2 = h2.wrapping_add(h1);
        h1 = fmix64(h1);
        h2 = fmix64(h2);
        h1 = h1.wrapping_add(h2);
        h2 = h2.wrapping_add(h1);
        (h1, h2)
    }
}

fn base_hashes(data: &[u8]) -> [u64; 4] {
    let mut digest = Digest::default();
    let mut blocks = data.chunks_exact(BLOCK);
    for block in &mut blocks {
        digest.block(block);
    }

    // Zero extension produces the same little-endian words for every
    // partial block, including an empty tail where both mixes return zero.
    let rest = blocks.remainder();
    let mut tail = [0; BLOCK];
    tail[..rest.len()].copy_from_slice(rest);
    let (first, second) = digest.finish(data.len() as u64, &tail);

    tail[rest.len()] = 1;
    if rest.len() + 1 == BLOCK {
        digest.block(&tail);
        tail.fill(0);
    }
    let (third, fourth) = digest.finish(data.len() as u64 + 1, &tail);
    [first, second, third, fourth]
}

/// Produce the word index and bit mask used for both insertion and lookup.
pub(super) fn positions(data: &[u8]) -> impl Iterator<Item = (usize, u64)> {
    let h = base_hashes(data);
    (0..BLOOM_FILTER_K as usize).map(move |i| {
        let step = h[2 + ((i + i % 2) % 4) / 2];
        let bit = h[i % 2].wrapping_add((i as u64).wrapping_mul(step)) % BLOOM_FILTER_M as u64;
        ((bit / 64) as usize, 1 << (bit % 64))
    })
}
