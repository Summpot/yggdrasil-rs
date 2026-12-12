//! Wire compatibility with github.com/bits-and-blooms/bloom/v3 v3.7.0.
use yggdrasil_routing::{BLOOM_FILTER_U, RoutingBloom};

#[test]
fn reference_positions_cover_every_tail_size_and_a_full_public_key() {
    // Go Locations(data, 8) modulo 8192, with data[i] = byte(i*37 + 17).
    let positions: [[usize; 8]; 18] = [
        [0, 1925, 3850, 6722, 6232, 1433, 3358, 4762],
        [2810, 210, 3810, 1974, 3098, 2210, 5810, 2262],
        [2377, 7445, 279, 1142, 3497, 3249, 4275, 2262],
        [5, 5448, 5329, 5823, 6785, 7904, 7785, 4411],
        [5519, 7655, 3425, 4825, 5811, 3467, 7429, 5117],
        [6655, 1750, 205, 3000, 1291, 5234, 3689, 5828],
        [453, 626, 6243, 7015, 1909, 4014, 1439, 279],
        [2448, 2912, 4478, 4074, 2620, 6972, 346, 4246],
        [1335, 5183, 147, 4209, 1975, 2807, 5963, 4849],
        [2338, 1537, 3748, 7765, 3390, 4357, 6568, 625],
        [7166, 6594, 5894, 3068, 7078, 4050, 3350, 2980],
        [7838, 4116, 5964, 6637, 1758, 368, 2216, 557],
        [6659, 3771, 1033, 4450, 1083, 711, 6165, 7066],
        [3375, 4100, 7097, 2509, 3735, 3352, 6349, 2869],
        [4391, 6653, 7563, 6823, 1271, 4805, 5715, 3703],
        [5014, 8130, 3150, 5965, 6346, 4402, 7614, 7297],
        [5784, 5281, 926, 3819, 596, 3757, 7594, 6823],
        [6048, 1133, 4868, 570, 1780, 6965, 2508, 4494],
    ];
    for (len, row) in (0..=16).chain([32]).zip(positions) {
        let input: Vec<_> = (0..len).map(|i| (i * 37 + 17) as u8).collect();
        let mut expected = [0; BLOOM_FILTER_U];
        for bit in row {
            expected[bit / 64] |= 1u64 << (bit % 64);
        }
        let mut filter = RoutingBloom::new();
        filter.add_bytes(&input);
        assert_eq!(filter.words(), &expected, "length {len}");
        assert!(filter.test_bytes(&input));
    }
}

#[test]
fn compressed_words_use_most_significant_flags_and_big_endian_literals() {
    use yggdrasil_routing::WireBloom;
    use yggdrasil_wire::{WireDecode, WireEncode};
    let mut words = [0; BLOOM_FILTER_U];
    words[1] = u64::MAX;
    words[2] = 0x0102030405060708;
    words[127] = u64::MAX;

    let mut flags0 = [0xff; 16];
    flags0[0] = 0x9f;
    flags0[15] = 0xfe;
    let mut flags1 = [0; 16];
    flags1[0] = 0x40;
    flags1[15] = 1;
    let want = [
        flags0.as_slice(),
        flags1.as_slice(),
        &[1, 2, 3, 4, 5, 6, 7, 8],
    ]
    .concat();
    let bloom = RoutingBloom::from_words(words);
    let mut bytes = vec![0xa5];
    let wire = WireBloom::from_bloom(&bloom);
    wire.wire_encode(&mut bytes).unwrap();
    assert_eq!(bytes.remove(0), 0xa5);
    assert_eq!(bytes, want);
    assert_eq!(bytes.len(), wire.wire_size());
    for cut in 0..bytes.len() {
        assert!(WireBloom::wire_decode(&mut &bytes[..cut]).is_err());
    }
    bytes.push(0x55);
    let mut data = bytes.as_slice();
    assert_eq!(
        WireBloom::wire_decode(&mut data)
            .unwrap()
            .to_bloom()
            .unwrap(),
        bloom
    );
    assert_eq!(data, [0x55]);
}

#[test]
fn invalid_bloom_payloads_do_not_replace_received_state() {
    use std::sync::Arc;
    use yggdrasil_routing::{DefaultCallbacks, Router, RouterConfig};
    use yggdrasil_types::{PrivateKey, PublicKey};
    let mut r = Router::new(
        PrivateKey::generate(),
        RouterConfig::default(),
        Arc::new(DefaultCallbacks),
    );
    let peer = PublicKey::from([1; 32]);
    r.add_peer(peer, 0);
    let mut full = Vec::new();
    RoutingBloom::from_words([u64::MAX; BLOOM_FILTER_U]).encode_to(&mut full);
    assert_eq!(full.len(), 32);
    r.handle_inbound_bloom(&peer, &full).unwrap();
    let mut empty = Vec::new();
    RoutingBloom::new().encode_to(&mut empty);
    empty.push(0);
    for invalid in [empty, vec![0xff; 32], vec![0; 32], vec![0xff; 31]] {
        assert!(r.handle_inbound_bloom(&peer, &invalid).is_err());
        assert!(r.recv_bloom_test(&peer, &peer));
    }
}
