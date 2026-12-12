//! Signed topology changes should be forwarded once per eligible peer.
use std::{sync::Arc, time::Duration};
use yggdrasil_routing::{DefaultCallbacks, Router, RouterConfig};
use yggdrasil_types::{PrivateKey, PublicKey};
use yggdrasil_wire::{RouterAnnounce, RouterSigReq, RouterSigRes};

fn router(key: PrivateKey) -> Router {
    Router::new(key, RouterConfig::default(), Arc::new(DefaultCallbacks))
}

fn ordered_pair() -> (PrivateKey, PrivateKey) {
    let a = PrivateKey::from_seed(&[1; 32]);
    let b = PrivateKey::from_seed(&[2; 32]);
    if a.public_key().less(&b.public_key()) {
        (a, b)
    } else {
        (b, a)
    }
}

fn announcement(node: &PrivateKey, parent: &PrivateKey, seq: u64, nonce: u64) -> RouterAnnounce {
    let key = node.public_key();
    let port = if key == parent.public_key() { 0 } else { 7 };
    let sig_res = RouterSigRes::signed(RouterSigReq::new(seq, nonce), port, &key, parent);
    let parent = parent.public_key();
    RouterAnnounce {
        key,
        parent,
        sig: node.sign(&sig_res.bytes_for_sig(&key, &parent)),
        sig_res,
    }
}

fn one_update(r: &mut Router, to: PublicKey) -> RouterAnnounce {
    let mut updates = r.collect_announcements();
    assert_eq!(updates.len(), 1);
    let (recipient, update) = updates.pop().unwrap();
    assert_eq!(recipient, to);
    assert!(update.check());
    assert!(r.collect_announcements().is_empty());
    update
}

#[test]
fn replacing_a_root_announcement_reaches_peers_that_saw_the_old_version() {
    let mut r = router(PrivateKey::generate());
    let remote = PrivateKey::generate().public_key();
    assert!(r.become_root());
    r.add_peer(remote, 0);
    let first = one_update(&mut r, remote);
    assert!(r.become_root());
    let second = one_update(&mut r, remote);
    assert_eq!(second.key, *r.public_key());
    assert_eq!(second.parent, second.key);
    assert_eq!(second.sig_res.req.seq, first.sig_res.req.seq + 1);
}

#[test]
fn verify_then_prefer_new_sequence_lower_parent_and_lower_nonce_in_order() {
    let mut r = router(PrivateKey::generate());
    let (small, big) = ordered_pair();
    let node = PrivateKey::generate();
    let source = PrivateKey::generate().public_key();
    let sink = PrivateKey::generate().public_key();
    for peer in [node.public_key(), source, sink] {
        r.add_peer(peer, 0);
    }
    let original = announcement(&node, &big, 4, 8);
    assert!(r.handle_announce(&source, &original));
    assert_eq!(one_update(&mut r, sink), original);

    let mut forged = announcement(&node, &small, 5, 0);
    forged.sig = original.sig;
    for stale in [
        forged,
        original,
        announcement(&node, &small, 3, 0),
        announcement(&node, &big, 4, 9),
    ] {
        assert!(!r.handle_announce(&sink, &stale));
        assert!(r.collect_announcements().is_empty());
    }
    for next in [
        announcement(&node, &big, 4, 7),
        announcement(&node, &small, 4, 9),
        announcement(&node, &big, 5, 10),
    ] {
        assert!(r.handle_announce(&sink, &next));
        assert_eq!(one_update(&mut r, source), next);
    }
}

#[test]
fn losing_a_confirmed_parent_waits_one_tick_and_then_reannounces_self() {
    let (root, local) = ordered_pair();
    let peer = root.public_key();
    let mut r = router(local);
    r.add_peer_with_port(peer, 9, 0);
    assert!(r.handle_announce(&peer, &announcement(&root, &root, 2, 8)));
    let req = r.pending_requests().remove(0).1;
    let res = RouterSigRes::signed(req, 12, r.public_key(), &root);
    r.handle_sig_response(&peer, &res, Duration::from_millis(12));
    r.do_maintenance();
    assert_eq!(r.get_root_and_path(r.public_key()), (peer, vec![12]));
    let other = PrivateKey::generate().public_key();
    r.add_peer_with_port(other, 10, 0);
    let old = r.collect_announcements();
    assert!(
        old.iter()
            .any(|(p, a)| *p == other && a.key == *r.public_key() && a.parent == peer)
    );
    r.remove_peer(&peer, 9);
    r.do_maintenance();
    assert!(r.collect_announcements().is_empty());
    r.do_maintenance();
    let new = one_update(&mut r, other);
    assert_eq!(new.key, *r.public_key());
    assert_eq!(new.parent, *r.public_key());
    assert_eq!(new.sig_res.port, 0);
    assert_eq!(new.sig_res.req.seq, res.req.seq + 1);
}

#[test]
fn queued_changes_coalesce_without_echoing_the_latest_relay_or_subject() {
    let mut r = router(PrivateKey::generate());
    let a = PrivateKey::generate().public_key();
    let b = PrivateKey::generate().public_key();
    let node = PrivateKey::generate();
    let key = node.public_key();
    for peer in [a, b, key] {
        r.add_peer(peer, 0);
    }
    let first = announcement(&node, &node, 5, 6);
    let latest = announcement(&node, &node, 6, 7);
    assert!(r.handle_announce(&a, &first));
    assert!(r.handle_announce(&b, &latest));
    assert!(!r.handle_announce(&a, &first));
    assert_eq!(one_update(&mut r, a), latest);

    // Another stream for an existing peer shares its announcement history.
    r.add_peer_with_port(a, 10, 0);
    assert!(r.collect_announcements().is_empty());

    // A new peer must receive the latest version even if it previously relayed it.
    let late = PrivateKey::generate().public_key();
    let port = r.add_peer(late, 0).port;
    assert_eq!(one_update(&mut r, late), latest);
    let next = announcement(&node, &node, 7, 8);
    assert!(r.handle_announce(&late, &next));
    r.remove_peer(&late, port);
    r.add_peer_with_port(late, port, 0);
    let updates = r.collect_announcements();
    assert_eq!(updates.len(), 3);
    for peer in [a, b, late] {
        assert!(updates.contains(&(peer, next.clone())));
    }
    assert!(r.collect_announcements().is_empty());
}

fn respond(r: &mut Router, node: &PrivateKey, port: u64, rtt: u64) {
    let key = node.public_key();
    let (_, req) = r
        .pending_requests()
        .into_iter()
        .find(|(peer, _)| *peer == key)
        .unwrap();
    let res = RouterSigRes::signed(req, port, r.public_key(), node);
    r.handle_sig_response(&key, &res, Duration::from_millis(rtt));
}

#[test]
fn keep_the_incumbent_until_it_disconnects_or_a_smaller_root_is_confirmed() {
    let mut keys = [1, 2, 3, 4, 5].map(|value| PrivateKey::from_seed(&[value; 32]));
    keys.sort_by_key(|k| *k.public_key().as_bytes());
    let [small, root, first, second, local] = keys;
    let mut r = router(local);
    let a = first.public_key();
    let b = second.public_key();
    r.add_peer_with_port(a, 1, 0);
    r.add_peer_with_port(b, 2, 0);
    assert!(r.handle_announce(&a, &announcement(&root, &root, 1, 3)));
    assert!(r.handle_announce(&a, &announcement(&first, &root, 1, 3)));
    assert!(r.handle_announce(&b, &announcement(&second, &root, 1, 3)));
    respond(&mut r, &first, 11, 20);
    respond(&mut r, &second, 12, 80);
    r.do_maintenance();
    assert_eq!(
        r.get_root_and_path(r.public_key()),
        (root.public_key(), vec![7, 11])
    );

    // Even a cheaper path to the same root should not cause reparenting.
    r.remove_peer(&b, 2);
    r.add_peer_with_port(b, 2, 0);
    respond(&mut r, &second, 12, 1);
    r.do_maintenance();
    assert_eq!(
        r.get_root_and_path(r.public_key()),
        (root.public_key(), vec![7, 11])
    );
    r.remove_peer(&a, 1);
    r.do_maintenance();
    assert_eq!(
        r.get_root_and_path(r.public_key()),
        (root.public_key(), vec![7, 12])
    );

    // A smaller root must be considered even if the link costs more.
    r.add_peer_with_port(small.public_key(), 3, 0);
    assert!(r.handle_announce(&small.public_key(), &announcement(&small, &small, 1, 3)));
    respond(&mut r, &small, 13, 500);
    r.do_maintenance();
    assert_eq!(
        r.get_root_and_path(r.public_key()),
        (small.public_key(), vec![13])
    );
}

#[test]
fn a_child_cannot_become_our_parent_after_we_lose_our_link_to_the_root() {
    let (root, local) = ordered_pair();
    let child = PrivateKey::generate();
    let peer = root.public_key();
    let mut r = router(local.clone());
    r.add_peer_with_port(peer, 1, 0);
    r.add_peer_with_port(child.public_key(), 2, 0);
    assert!(r.handle_announce(&peer, &announcement(&root, &root, 1, 3)));
    respond(&mut r, &root, 3, 10);
    r.do_maintenance();
    assert!(r.handle_announce(&child.public_key(), &announcement(&child, &local, 1, 3)));
    respond(&mut r, &child, 4, 1);
    r.remove_peer(&peer, 1);
    r.do_maintenance();
    assert_eq!(r.get_root_and_path(r.public_key()), (peer, vec![3]));
    r.do_maintenance();
    assert_eq!(r.get_ancestry(r.public_key()), [local.public_key()]);
}
