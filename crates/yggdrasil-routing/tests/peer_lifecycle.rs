//! Public peer and router views must agree after every port transition.
use std::sync::Arc;
use yggdrasil_routing::{DefaultCallbacks, PeerManager, Router, RouterConfig};
use yggdrasil_types::{PrivateKey, PublicKey};

#[test]
fn removing_one_of_two_ports_frees_its_reverse_mapping() {
    let mut peers = PeerManager::new();
    let a = PublicKey::from([1; 32]);
    let b = PublicKey::from([2; 32]);
    peers.add_peer_with_port(a, 1, 0);
    peers.add_peer_with_port(a, 4, 1);
    assert!(!peers.remove_peer(&b, 1));
    assert_eq!(peers.key_for_port(1), Some(a));
    assert!(peers.remove_peer(&a, 1));
    assert!(peers.get_by_port(1).is_none());
    assert_eq!(peers.key_for_port(1), None);
    assert_eq!(peers.key_for_port(4), Some(a));
    assert_eq!(peers.add_peer(b, 0).port, 1);
    assert!(!peers.remove_peer(&a, 1));
    assert_eq!(peers.key_for_port(1), Some(b));
    assert_eq!(peers.peer_count(), 2);
    assert_eq!(peers.connection_count(), 2);
}

fn router() -> Router {
    let mut router = Router::new(
        PrivateKey::generate(),
        RouterConfig::default(),
        Arc::new(DefaultCallbacks),
    );
    assert!(router.become_root());
    router
}

#[test]
fn reassigning_the_last_port_retires_old_peer_control_state() {
    let mut r = router();
    let a = PrivateKey::generate().public_key();
    let b = PrivateKey::generate().public_key();
    r.add_peer_with_port(a, 1, 0);
    r.add_peer_with_port(a, 2, 0);
    r.set_on_tree(&a, true);
    r.add_peer_with_port(b, 1, 0);
    assert!(r.is_on_tree(&a));
    assert_eq!(r.pending_requests().len(), 2);
    r.add_peer_with_port(b, 2, 0);
    assert!(!r.is_on_tree(&a));
    assert_eq!(r.pending_requests().len(), 1);
    assert_eq!(r.pending_requests()[0].0, b);
    let recipients: Vec<_> = r
        .collect_announcements()
        .into_iter()
        .map(|(peer, _)| peer)
        .collect();
    assert_eq!(recipients, [b]);
    r.remove_peer(&a, 2);
    assert_eq!(r.pending_requests().len(), 1);
}

#[test]
fn a_new_registration_does_not_inherit_queued_blooms() {
    let mut r = router();
    let peer = PrivateKey::generate().public_key();
    r.add_peer_with_port(peer, 1, 0);
    r.set_on_tree(&peer, true);
    r.do_maintenance();
    assert!(!r.take_pending_blooms().is_empty());
    r.set_on_tree(&peer, true);
    r.do_maintenance();
    r.remove_peer(&peer, 1);
    r.add_peer_with_port(peer, 2, 0);
    assert!(r.take_pending_blooms().is_empty());
}

#[test]
fn mixed_port_operations_match_a_single_table() {
    let mut peers = PeerManager::new();
    let mut model = std::collections::BTreeMap::new();
    let mut value = 0x1357_u32;
    for _ in 0..512 {
        value = value.wrapping_mul(1664525).wrapping_add(1013904223);
        let port = u64::from((value >> 8) % 11 + 1);
        let key = PublicKey::from([((value >> 16) % 4) as u8; 32]);
        if value >> 31 == 0 {
            peers.add_peer_with_port(key, port, 0);
            model.insert(port, key);
        } else {
            let matched = model.get(&port) == Some(&key);
            assert_eq!(peers.remove_peer(&key, port), matched);
            if matched {
                model.remove(&port);
            }
        }
        assert_eq!(peers.connection_count(), model.len());
        assert_eq!(
            peers.iter().map(|(_, ports)| ports.len()).sum::<usize>(),
            model.len()
        );
        for port in 1..=11 {
            let owner = model.get(&port).copied();
            assert_eq!(peers.key_for_port(port), owner);
            assert_eq!(peers.get_by_port(port).map(|p| p.key), owner);
        }
    }
}
