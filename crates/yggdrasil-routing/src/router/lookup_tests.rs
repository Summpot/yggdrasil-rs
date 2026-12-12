//! Small synthetic topologies exercise coordinates and cost without signing.
//! The announcement tests cover admission with both real signatures.
use super::Router;
use crate::{DefaultCallbacks, RouterConfig, RouterInfo};
use std::{sync::Arc, time::Duration};
use yggdrasil_types::{PeerPort, PrivateKey, PublicKey, Signature};
use yggdrasil_wire::{RouterSigReq, RouterSigRes};

fn router() -> Router {
    Router::new(
        PrivateKey::from_seed(&[5; 32]),
        RouterConfig::default(),
        Arc::new(DefaultCallbacks),
    )
}

fn entry(r: &mut Router, key: PublicKey, parent: PublicKey, port: PeerPort) {
    r.infos.insert(
        key,
        RouterInfo {
            parent,
            sig_res: RouterSigRes {
                req: RouterSigReq::new(3, 4),
                port,
                psig: Signature::default(),
            },
            sig: Signature::default(),
        },
    );
}

fn connect(r: &mut Router, key: PublicKey, port: PeerPort, priority: u8, millis: u64) {
    r.add_peer_with_port(key, port, priority);
    r.peers.get_mut(&key, port).unwrap().latency = Duration::from_millis(millis);
}

#[test]
fn ancestry_exposes_partial_history_but_failed_walks_have_no_coordinates() {
    let mut r = router();
    let a = PublicKey::from([1; 32]);
    let b = PublicKey::from([2; 32]);
    let c = PublicKey::from([3; 32]);
    entry(&mut r, a, b, 7);
    entry(&mut r, b, c, 8);
    assert!(r.get_ancestry(&c).is_empty());
    assert_eq!(r.get_path(&c), None);
    assert_eq!(r.get_ancestry(&a), [b, a]);
    assert_eq!(r.get_root_and_path(&a), (a, vec![]));
    assert_eq!(r.get_path(&a), Some(vec![]));
    entry(&mut r, c, b, 9);
    assert_eq!(r.get_ancestry(&a), [c, b, a]);
    assert_eq!(r.get_root_and_path(&a), (a, vec![]));
    assert_eq!(r.get_root_and_path(&b), (b, vec![]));
    entry(&mut r, c, c, 0);
    assert_eq!(r.get_ancestry(&a), [c, b, a]);
    assert_eq!(r.get_root_and_path(&a), (c, vec![8, 7]));
    assert_eq!(r.get_path(&a), Some(vec![8, 7]));
}

#[test]
fn lookup_requires_strict_progress_within_a_confirmed_tree() {
    let mut r = router();
    let me = *r.public_key();
    let alien = PublicKey::from([1; 32]);
    let peer = PublicKey::from([2; 32]);
    entry(&mut r, me, me, 0);
    entry(&mut r, alien, alien, 0);
    entry(&mut r, peer, alien, 8);
    connect(&mut r, peer, 9, 0, 1);
    let mut mark = u64::MAX;
    assert_eq!(r.lookup(&[8, 7], &mut mark), None);
    assert_eq!(mark, 2);
    entry(&mut r, peer, me, 8);
    assert_eq!(r.lookup(&[8, 7], &mut mark), None);
    assert_eq!(mark, 2);
    assert_eq!(r.lookup(&[8], &mut mark), Some((peer, 9)));
    assert_eq!(mark, 1);
    assert_eq!(r.lookup(&[8, 7], &mut mark), None);
    assert_eq!(mark, 1);
    entry(&mut r, me, peer, 4);
    mark = 35;
    assert_eq!(r.lookup(&[8], &mut mark), None);
    assert_eq!(mark, 35);
}

#[test]
fn peer_selection_uses_cost_times_distance_then_distance() {
    let mut r = router();
    let me = *r.public_key();
    let a = PublicKey::from([1; 32]);
    let b = PublicKey::from([2; 32]);
    entry(&mut r, me, me, 0);
    entry(&mut r, a, me, 1);
    entry(&mut r, b, a, 2);
    connect(&mut r, a, 7, 20, 3);
    connect(&mut r, b, 8, 0, 7);
    let mut mark = u64::MAX;
    assert_eq!(r.lookup(&[1, 2, 3], &mut mark), Some((a, 7)));
    assert_eq!(mark, 3);
    r.peers.get_mut(&b, 8).unwrap().latency = Duration::from_millis(6);
    mark = u64::MAX;
    assert_eq!(r.lookup(&[1, 2, 3], &mut mark), Some((b, 8)));
}

#[test]
fn link_priority_only_breaks_ties_between_ports_of_the_same_peer() {
    let mut r = router();
    let me = *r.public_key();
    let a = PublicKey::from([1; 32]);
    let b = PublicKey::from([2; 32]);
    entry(&mut r, me, me, 0);
    entry(&mut r, a, me, 1);
    entry(&mut r, b, me, 1);
    connect(&mut r, a, 7, 2, 1);
    connect(&mut r, a, 8, 1, 50);
    let mut mark = u64::MAX;
    assert_eq!(r.lookup(&[1], &mut mark), Some((a, 8)));

    r.remove_peer(&a, 7);
    connect(&mut r, b, 9, 0, 50);
    mark = u64::MAX;
    assert_eq!(r.lookup(&[1], &mut mark), Some((a, 8)));
    r.peers.get_mut(&b, 9).unwrap().latency = Duration::from_millis(49);
    mark = u64::MAX;
    assert_eq!(r.lookup(&[1], &mut mark), Some((b, 9)));
}
