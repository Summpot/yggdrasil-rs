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
