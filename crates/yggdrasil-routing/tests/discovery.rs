//! Discovery contracts for both full and transformed destination keys.
use std::time::Duration;
use yggdrasil_routing::{Pathfinder, RouterConfig};
use yggdrasil_types::{PrivateKey, PublicKey};
use yggdrasil_wire::{PathNotify, PathNotifyInfo, Traffic};

fn finder() -> Pathfinder {
    Pathfinder::new(RouterConfig {
        path_timeout: Duration::ZERO,
        path_throttle: Duration::from_secs(2),
        ..Default::default()
    })
}

#[test]
fn known_path_precedes_transformed_throttle_and_broken_paths_retry() {
    let mut f = finder();
    let dest = PublicKey::from([1; 32]);
    let partial = PublicKey::from([2; 32]);
    f.mark_lookup_sent(dest);
    assert!(f.rumors.is_empty());
    f.mark_lookup_sent_for(dest, partial);
    let sent = f.rumors[&partial].send_time;
    assert!(f.should_send_lookup(&dest));
    assert!(!f.should_send_lookup_for(&dest, &partial));
    f.start_rumor(dest, partial);
    assert_eq!(f.rumors[&partial].send_time, sent);

    f.install_path(dest, vec![7], 1);
    assert!(!f.should_send_lookup(&dest));
    f.paths.get_mut(&dest).unwrap().req_time -= Duration::from_secs(3);
    assert!(f.should_send_lookup_for(&dest, &partial));
    f.mark_lookup_sent_for(dest, partial);
    assert_eq!(f.rumors[&partial].send_time, sent);
    assert!(!f.should_send_lookup_for(&dest, &partial));
    let last = f.paths[&dest].req_time;
    f.mark_broken(&dest);
    f.reset_timeout(&dest);
    assert!(f.has_path(&dest));
    assert_eq!(f.paths[&dest].req_time, last);
    assert!(f.get_path(&dest).is_none());
    assert!(f.should_send_lookup(&dest));
    assert!(f.should_send_lookup_for(&dest, &partial));

    // A zero timeout expires both tables on the next explicit cleanup.
    f.cleanup_expired();
    assert!(f.paths.is_empty());
    assert!(f.rumors.is_empty());
}

fn notify(key: &PrivateKey, dest: PublicKey, seq: u64, path: Vec<u64>) -> PathNotify {
    let mut info = PathNotifyInfo {
        seq,
        path,
        sig: Default::default(),
    };
    info.sign(key);
    PathNotify {
        path: vec![],
        watermark: u64::MAX,
        source: key.public_key(),
        dest,
        info,
    }
}

#[test]
fn only_a_valid_newer_path_for_us_can_claim_the_buffered_packet() {
    let mut f = finder();
    let key = PrivateKey::generate();
    let source = key.public_key();
    let local = PublicKey::from([2; 32]);
    let partial = PublicKey::from([3; 32]);
    let answer = notify(&key, local, 3, vec![7, 8]);
    let mut forged = answer.clone();
    forged.info.path[0] += 1;
    f.cache_rumor_traffic(partial, Box::new(Traffic::new(local, partial, vec![13])));
    assert!(!f.handle_notify(&answer, &source, |_| partial));
    assert!(!f.handle_notify(&forged, &local, |_| partial));
    assert!(!f.has_path(&source));
    assert!(f.handle_notify(&answer, &local, |_| partial));
    assert!(!f.rumors.contains_key(&partial));
    let packet = f.take_cached_traffic(&source).unwrap();
    assert_eq!(packet.dest, source);
    assert_eq!(packet.payload, [13]);
    assert!(f.take_cached_traffic(&source).is_none());

    for seq in [2, 3] {
        assert!(!f.handle_notify(&notify(&key, local, seq, vec![5]), &local, |_| partial));
    }
    assert_eq!(f.get_path(&source).unwrap(), &[7, 8]);
    assert!(f.handle_notify(&notify(&key, local, 4, vec![7, 8]), &local, |_| partial));
    assert_eq!(f.paths[&source].seq, 4);
}

#[test]
fn valid_unsolicited_paths_are_still_accepted() {
    let mut f = finder();
    let key = PrivateKey::generate();
    let dest = PublicKey::from([4; 32]);
    let signed = notify(&key, dest, 8, vec![]);
    let transforms = std::cell::Cell::new(0);
    assert!(f.handle_notify(&signed, &dest, |key| {
        transforms.set(transforms.get() + 1);
        *key
    }));
    assert_eq!(transforms.get(), 1);
    assert!(!f.handle_notify(&signed, &dest, |_| panic!(
        "replay should be rejected before transformation"
    )));
    assert!(f.get_path(&key.public_key()).unwrap().is_empty());
    assert!(f.take_cached_traffic(&key.public_key()).is_none());
}

#[test]
fn begin_lookup_throttles_the_transformed_key_without_overwriting_the_first_packet() {
    use std::sync::Arc;
    use yggdrasil_routing::{Router, RouterCallbacks};
    struct SharedPrefix;
    impl RouterCallbacks for SharedPrefix {
        fn bloom_transform(&self, _: &PublicKey) -> PublicKey {
            PublicKey::from([9; 32])
        }
        fn path_notify(&self, _: &PublicKey) {}
    }
    let key = PrivateKey::generate();
    let dest = key.public_key();
    let mut r = Router::new(
        PrivateKey::generate(),
        RouterConfig {
            path_throttle: Duration::from_secs(60),
            ..Default::default()
        },
        Arc::new(SharedPrefix),
    );
    let me = *r.public_key();
    let partial = PublicKey::from([8; 32]);
    let first = Traffic::new(me, partial, vec![1]);
    let second = Traffic::new(me, dest, vec![2]);
    let lookup = r.begin_path_lookup(partial, Some(first)).unwrap();
    assert_eq!(lookup.source, me);
    assert_eq!(lookup.dest, partial);
    assert!(lookup.from.is_empty());
    assert!(r.begin_path_lookup(dest, Some(second)).is_none());
    let cached = r
        .handle_path_notify(&notify(&key, me, 42, vec![3]))
        .unwrap();
    assert_eq!(cached.dest, dest);
    assert_eq!(cached.payload, [1]);
    assert!(r.begin_path_lookup(dest, None).is_none());
    r.mark_path_broken(&dest);
    assert!(r.begin_path_lookup(dest, None).is_some());
}

#[test]
fn cached_and_live_announcements_sign_the_supplied_coordinates() {
    let key = PrivateKey::generate();
    let mut f = finder();
    f.update_info(vec![7, 8], &key);
    let live = Pathfinder::signed_info(vec![7, 8], &key);
    for info in [f.info, live] {
        assert!(info.seq > 0);
        assert_eq!(info.path, [7, 8]);
        assert!(info.verify(&key.public_key()));
    }
}
