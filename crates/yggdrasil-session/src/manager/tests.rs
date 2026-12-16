use super::*;
use crate::SessionType;
use std::{sync::mpsc, time::Duration};

// Public callers can keep a guard on an established session. No other
// peer should be locked out of the manager while we wait for that guard.
#[test]
fn a_busy_session_does_not_block_other_peers() {
    let sessions = SessionManager::new(SecretKey::generate());
    let busy = SecretKey::generate().public_key();
    let other = SecretKey::generate().public_key();
    let init = SessionInit::new(&Default::default(), &Default::default(), 0);
    let (session, _) = sessions.session_for_init(&busy, &init);
    for operation in ["write", "receive", "init", "list", "cleanup"] {
        std::thread::scope(|scope| {
            let guard = session.write();
            let worker = scope.spawn(|| match operation {
                "write" => {
                    sessions.write_to(busy, vec![1]);
                }
                "receive" => {
                    sessions.handle_data(&busy, &[SessionType::Traffic as u8]);
                }
                "init" => {
                    sessions.handle_init(&busy, &init);
                }
                "list" => {
                    sessions.list_sessions();
                }
                _ => sessions.cleanup(),
            });
            let deadline = Instant::now() + Duration::from_secs(2);
            // Ensure the worker has reached this session before
            // running a second request. Avoid timing assumptions.
            while !worker.is_finished() && Arc::strong_count(&session) == 2 {
                assert!(Instant::now() < deadline);
                std::thread::yield_now();
            }
            let mgr = &sessions;
            let (done, check) = mpsc::channel();
            scope.spawn(move || {
                let result = mgr.write_to(other, vec![2]);
                let _ = done.send(matches!(result, WriteResult::NeedInit { .. }));
            });
            let result = check.recv_timeout(Duration::from_secs(2));
            drop(guard);
            assert_eq!(result, Ok(true), "waiting for {operation}");
        });
    }
}

#[test]
fn a_blocked_writer_rechecks_the_session_after_retirement() {
    let sessions = SessionManager::new(SecretKey::generate());
    let key = SecretKey::generate().public_key();
    let init = SessionInit::new(&Default::default(), &Default::default(), 0);
    let (old, _) = sessions.session_for_init(&key, &init);
    std::thread::scope(|scope| {
        let guard = old.write();
        let writer = scope.spawn(|| sessions.write_to(key, vec![42]));
        let deadline = Instant::now() + Duration::from_secs(2);
        while Arc::strong_count(&old) == 2 {
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        sessions
            .peers
            .try_write_for(Duration::from_secs(2))
            .unwrap()
            .remove(&key);
        let (new, _) = sessions.session_for_init(&key, &init);
        drop(guard);
        assert!(matches!(writer.join().unwrap(), WriteResult::Send { .. }));
        assert_eq!(old.read().tx, 0);
        assert_eq!(new.read().tx, 1);
    });
}

fn age_pending(manager: &SessionManager, key: &PublicKey, idle: bool) {
    let mut peers = manager.peers.write();
    let Some(PeerSession::Pending(pending)) = peers.get_mut(key) else {
        panic!("missing pending handshake")
    };
    let elapsed = SESSION_TIMEOUT + Duration::from_secs(1);
    pending.buffer.created_at -= elapsed;
    if idle {
        pending.last_write -= elapsed;
    }
}

#[test]
fn pending_maintenance_releases_idle_data_but_keeps_new_writes_and_replay_state() {
    let manager = SessionManager::new(SecretKey::generate());
    let idle = SecretKey::generate().public_key();
    let fresh = SecretKey::generate().public_key();
    let peer = SecretKey::generate().public_key();
    for key in [idle, fresh] {
        manager.write_to(key, vec![42]);
    }
    age_pending(&manager, &idle, true);
    age_pending(&manager, &fresh, false);
    let init = SessionInit::new(&Default::default(), &Default::default(), 0);
    assert!(matches!(
        manager.handle_init(&peer, &init),
        HandleResult::SendAck { .. }
    ));
    let active = manager.get_session(&peer).unwrap();
    active.write().last_activity -= SESSION_TIMEOUT + Duration::from_secs(1);

    manager.cleanup_pending();
    assert!(!manager.peers.read().contains_key(&idle));
    assert!(manager.peers.read().contains_key(&fresh));
    assert!(matches!(
        manager.handle_init(&peer, &init),
        HandleResult::Ignored
    ));
    // Explicit library cleanup still expires buffers by creation time.
    manager.cleanup();
    assert!(manager.peers.read().is_empty());
}

#[test]
fn a_late_ack_does_not_release_an_abandoned_message() {
    let a = SecretKey::generate();
    let b = SecretKey::generate();
    let (alice, bob) = (a.public_key(), b.public_key());
    let sender = SessionManager::new(a);
    let receiver = SessionManager::new(b);
    let WriteResult::NeedInit { init, .. } = sender.write_to(bob, vec![9]) else {
        panic!()
    };
    let frame = sender.encrypt_init(&bob, &init).unwrap();
    let HandleResult::SendAck { ack, .. } = receiver.handle_data(&alice, &frame) else {
        panic!()
    };
    age_pending(&sender, &bob, true);
    sender.cleanup_pending();
    let frame = receiver.encrypt_ack(&alice, &ack).unwrap();
    // No local keys survived expiry. Re-advertise only the newly generated
    // keys, without releasing the abandoned message or responding twice.
    assert!(matches!(
        sender.handle_data(&bob, &frame),
        HandleResult::SendAck {
            buffered_data: None,
            ..
        }
    ));
    assert!(matches!(
        sender.handle_data(&bob, &frame),
        HandleResult::Ignored
    ));
}

#[test]
fn continuous_writes_can_recover_after_the_first_ack_is_lost() {
    let a = SecretKey::generate();
    let b = SecretKey::generate();
    let (alice, bob) = (a.public_key(), b.public_key());
    let sender = SessionManager::new(a);
    let receiver = SessionManager::new(b);
    let send = |byte| {
        let WriteResult::NeedInit { init, .. } = sender.write_to(bob, vec![byte]) else {
            panic!()
        };
        let frame = sender.encrypt_init(&bob, &init).unwrap();
        (init, receiver.handle_data(&alice, &frame))
    };
    let (first, ack) = send(1);
    assert!(matches!(ack, HandleResult::SendAck { .. })); // dropped
    assert!(matches!(send(2).1, HandleResult::Ignored));
    age_pending(&sender, &bob, false);
    let (next, reply) = send(3);
    assert!(next.seq > first.seq);
    assert_ne!(next.current, first.current);
    assert_ne!(next.next, first.next);
    let HandleResult::SendAck { ack, .. } = reply else {
        panic!()
    };
    let frame = receiver.encrypt_ack(&alice, &ack).unwrap();
    let HandleResult::SendBuffered { data, .. } = sender.handle_data(&bob, &frame) else {
        panic!()
    };
    assert_eq!(data, [3]);
    let WriteResult::Send { data } = sender.write_to(bob, data) else {
        panic!()
    };
    assert!(
        matches!(receiver.handle_data(&alice, &data), HandleResult::Received { payload } if payload == [3])
    );
}

#[test]
fn unauthenticated_packets_do_not_create_peer_state() {
    let manager = SessionManager::new(SecretKey::generate());
    let key = SecretKey::generate().public_key();
    for frame in [&[][..], &[SessionType::Dummy as u8], &[255]] {
        assert!(matches!(
            manager.handle_data(&key, frame),
            HandleResult::Ignored
        ));
    }
    for tag in [SessionType::Init, SessionType::Ack] {
        assert!(matches!(
            manager.handle_data(&key, &[tag as u8]),
            HandleResult::Error
        ));
    }
    let packet = [SessionType::Traffic as u8];
    let challenge = || {
        let HandleResult::SendInit { dest, init } = manager.handle_data(&key, &packet) else {
            panic!()
        };
        assert_eq!(dest, key);
        init.current
    };
    assert_ne!(challenge(), challenge());
    assert!(manager.peers.read().is_empty());
}
