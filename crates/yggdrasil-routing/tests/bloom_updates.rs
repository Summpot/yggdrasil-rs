use std::collections::HashMap;
use yggdrasil_routing::{BLOOM_FILTER_U, BloomManager, RoutingBloom};
use yggdrasil_types::PublicKey;

fn key(n: u8) -> PublicKey {
    PublicKey::from([n; 32])
}

fn mask(bits: u64) -> RoutingBloom {
    let mut words = [0; BLOOM_FILTER_U];
    words[0] = bits;
    RoutingBloom::from_words(words)
}

#[test]
fn keep_shared_bits_and_delay_clearing_a_removed_bit_for_one_round() {
    let mut manager = BloomManager::new();
    let own = key(0);
    let a = key(1);
    let b = key(2);
    for (peer, bits) in [(a, 0b0011), (b, 0b0110)] {
        manager.add_peer(peer);
        manager.set_on_tree(&peer, true);
        manager.handle_bloom(&peer, mask(bits));
    }
    let mut expected = mask(0b0110);
    expected.add_key(&own);
    assert_eq!(manager.send_all_blooms(&own).len(), 2);
    assert_eq!(manager.get(&a).unwrap().send, expected);
    assert!(manager.send_all_blooms(&own).is_empty());
    manager.handle_bloom(&b, mask(0));
    assert!(manager.send_all_blooms(&own).is_empty());
    assert!(manager.get(&a).unwrap().z_dirty);
    let mut cleared = RoutingBloom::new();
    cleared.add_key(&own);
    assert_eq!(manager.send_all_blooms(&own), vec![(a, cleared.clone())]);
    assert!(!manager.get(&a).unwrap().z_dirty);
    manager.get_mut(&a).unwrap().seq = 3598;
    assert!(manager.send_all_blooms(&own).is_empty());
    assert_eq!(manager.send_all_blooms(&own), vec![(a, cleared)]);
    assert_eq!(manager.get(&a).unwrap().seq, 0);
}

#[test]
fn batch_updates_equal_separate_per_neighbor_unions_across_membership_changes() {
    let mut manager = BloomManager::new();
    let own = key(0);
    manager.set_transform(|_| key(42));
    for id in 1..=13 {
        manager.add_peer(key(id));
    }
    let mut rng = 0x69abcdu64;
    let mut next = || {
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
        rng
    };
    for round in 0..96 {
        for id in 1..=13 {
            let info = manager.get_mut(&key(id)).unwrap();
            info.on_tree = next() % 4 != 0;
            if round % 3 == 0 {
                let words = std::array::from_fn(|_| next() & next() & next() & next());
                info.recv = RoutingBloom::from_words(words);
            }
            if round % 7 == 0 {
                info.seq = 3599;
            }
        }

        let mut expected = HashMap::new();
        for (&target, info) in manager.iter().filter(|(_, info)| info.on_tree) {
            let mut want = RoutingBloom::new();
            want.add_key(&key(42));
            for (other, bloom) in manager.iter() {
                if other != &target && bloom.on_tree {
                    want.merge(&bloom.recv);
                }
            }
            let without_old = want.clone();
            if !info.z_dirty {
                want.merge(&info.send);
            }
            let dirty = want != without_old;
            let emit = want != info.send || info.seq >= 3599;
            expected.insert(
                target,
                (want, dirty, emit, if emit { 0 } else { info.seq + 1 }),
            );
        }
        let mut sent = manager
            .send_all_blooms(&own)
            .into_iter()
            .collect::<HashMap<_, _>>();
        for (peer, (want, dirty, emit, seq)) in expected {
            let info = manager.get(&peer).unwrap();
            assert_eq!(info.send, want);
            assert_eq!(info.z_dirty, dirty);
            assert_eq!(info.seq, seq);
            assert_eq!(sent.remove(&peer), emit.then_some(want));
        }
        assert!(sent.is_empty());
    }
}

#[test]
fn explicit_computation_includes_all_tree_members_for_an_off_tree_recipient() {
    let mut manager = BloomManager::new();
    let own = key(0);
    let peer = key(1);
    let outside = key(2);
    assert!(manager.get_bloom_for(&own, &peer, false).is_none());
    manager.add_peer(peer);
    manager.set_on_tree(&peer, true);
    manager.handle_bloom(&peer, mask(0b11));
    manager.add_peer(outside);
    manager.handle_bloom(&outside, mask(0b11));
    let mut want = mask(0b11);
    want.add_key(&own);
    assert_eq!(
        manager.get_bloom_for(&own, &outside, true),
        Some((want.clone(), true))
    );
    manager.set_on_tree(&peer, false);
    assert_eq!(
        manager.get_bloom_for(&own, &outside, true),
        Some((want, false))
    );
    assert!(manager.get(&outside).unwrap().z_dirty);
    assert!(manager.get_bloom_for(&own, &outside, false).unwrap().1);
    assert!(!manager.get(&outside).unwrap().z_dirty);
}

#[test]
fn only_adjacent_tree_members_receive_updates_and_loss_clears_once() {
    use yggdrasil_routing::RouterInfo;
    use yggdrasil_types::Signature;
    use yggdrasil_wire::{RouterSigReq, RouterSigRes};
    let entry = |parent| RouterInfo {
        parent,
        sig_res: RouterSigRes {
            req: RouterSigReq::new(1, 2),
            port: 7,
            psig: Signature::default(),
        },
        sig: Signature::default(),
    };
    let own = key(0);
    let parent = key(1);
    let child = key(2);
    let cousin = key(3);
    let mut manager = BloomManager::new();
    for k in [parent, child, cousin] {
        manager.add_peer(k);
    }
    let mut infos = HashMap::from([
        (own, entry(parent)),
        (child, entry(own)),
        (cousin, entry(parent)),
    ]);
    assert!(manager.fix_on_tree(&own, &infos).is_empty());
    assert!(manager.is_on_tree(&parent));
    assert!(manager.is_on_tree(&child));
    assert!(!manager.is_on_tree(&cousin));
    assert_eq!(manager.send_all_blooms(&own).len(), 2);
    infos.remove(&child);
    assert_eq!(
        manager.fix_on_tree(&own, &infos),
        vec![(child, RoutingBloom::new())]
    );
    assert!(manager.fix_on_tree(&own, &infos).is_empty());
    assert_eq!(manager.get(&child).unwrap().send, RoutingBloom::new());
}
