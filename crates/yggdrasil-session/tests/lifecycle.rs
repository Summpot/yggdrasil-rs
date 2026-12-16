//! Session transitions observable through the manager API.
use std::time::Duration;

use yggdrasil_session::{HandleResult, SESSION_TIMEOUT, SessionManager, WriteResult};
use yggdrasil_types::PrivateKey;

#[test]
fn pending_messages_replace_each_other_then_promote_once() {
    let a = PrivateKey::generate();
    let b = PrivateKey::generate();
    let (alice, bob) = (a.public_key(), b.public_key());
    let sender = SessionManager::new(a);
    let receiver = SessionManager::new(b);

    let pending = |msg: &[u8]| {
        let WriteResult::NeedInit { dest, init } = sender.write_to(bob, msg.to_vec()) else {
            panic!("not pending")
        };
        assert_eq!(dest, bob);
        init
    };
    let init = pending(b"earlier");
    let second = pending(b"latest");
    assert_eq!(init.seq, second.seq);
    assert_eq!(init.current, second.current);
    assert!(sender.get_session(&bob).is_none());
    assert!(sender.list_sessions().is_empty());

    let data = sender.encrypt_init(&bob, &init).unwrap();
    let HandleResult::SendAck {
        dest,
        ack,
        buffered_data,
    } = receiver.handle_data(&alice, &data)
    else {
        panic!("no ack")
    };
    assert_eq!(dest, alice);
    assert!(buffered_data.is_none());
    assert!(matches!(
        receiver.handle_data(&alice, &data),
        HandleResult::Ignored
    ));
    let ack = receiver.encrypt_ack(&alice, &ack).unwrap();
    let HandleResult::SendBuffered { dest, data } = sender.handle_data(&bob, &ack) else {
        panic!("missing buffered data")
    };
    assert_eq!(dest, bob);
    assert_eq!(data, b"latest");
    assert!(matches!(
        sender.handle_data(&bob, &ack),
        HandleResult::Ignored
    ));
    let WriteResult::Send { data } = sender.write_to(bob, data) else {
        panic!("still pending")
    };
    let mut damaged = data.clone();
    *damaged.last_mut().unwrap() ^= 1;
    assert!(matches!(
        receiver.handle_data(&alice, &damaged),
        HandleResult::Error
    ));
    assert!(
        matches!(receiver.handle_data(&alice, &data), HandleResult::Received { payload } if payload == b"latest")
    );
    assert!(matches!(
        receiver.handle_data(&alice, &data),
        HandleResult::Error
    ));
    assert_eq!(receiver.list_sessions()[0].rx_bytes, 6);
    assert_eq!(sender.list_sessions()[0].tx_bytes, 6);

    let active = sender.get_session(&bob).unwrap();
    active.write().last_activity -= SESSION_TIMEOUT + Duration::from_secs(1);
    sender.cleanup();
    assert!(sender.get_session(&bob).is_none());
    assert_ne!(pending(b"fresh").seq, init.seq);
}

#[test]
fn restarted_peer_recovers_from_a_stateless_challenge_on_the_same_identity() {
    let a = PrivateKey::generate();
    let b = PrivateKey::generate();
    let (alice, bob) = (a.public_key(), b.public_key());
    let client = SessionManager::new(a);
    let server = SessionManager::new(b.clone());
    let WriteResult::NeedInit { init, .. } = client.write_to(bob, vec![1]) else {
        panic!("expected a new handshake")
    };
    let frame = client.encrypt_init(&bob, &init).unwrap();
    let HandleResult::SendAck { ack, .. } = server.handle_data(&alice, &frame) else {
        panic!("missing initial acknowledgement")
    };
    let frame = server.encrypt_ack(&alice, &ack).unwrap();
    assert!(matches!(
        client.handle_data(&bob, &frame),
        HandleResult::SendBuffered { .. }
    ));

    drop(server);
    let server = SessionManager::new(b);
    let WriteResult::Send { data } = client.write_to(bob, vec![2]) else {
        panic!("expected the client to retain its session")
    };
    let HandleResult::SendInit { init, .. } = server.handle_data(&alice, &data) else {
        panic!("missing stateless challenge")
    };
    assert!(server.get_session(&alice).is_none());
    let frame = server.encrypt_init(&alice, &init).unwrap();
    let HandleResult::SendAck { ack, .. } = client.handle_data(&bob, &frame) else {
        panic!("missing challenge reply")
    };
    let frame = client.encrypt_ack(&bob, &ack).unwrap();
    let HandleResult::SendAck {
        ack,
        buffered_data: None,
        ..
    } = server.handle_data(&alice, &frame)
    else {
        panic!("the restarted peer must advertise its retained session keys")
    };
    assert!(matches!(
        server.handle_data(&alice, &frame),
        HandleResult::Ignored
    ));
    let frame = server.encrypt_ack(&alice, &ack).unwrap();
    assert!(matches!(
        client.handle_data(&bob, &frame),
        HandleResult::Ignored
    ));
    for (sender, receiver, from, to) in [
        (&client, &server, alice, bob),
        (&server, &client, bob, alice),
    ] {
        let WriteResult::Send { data } = sender.write_to(to, vec![3]) else {
            panic!("missing recovered session")
        };
        assert!(
            matches!(receiver.handle_data(&from, &data), HandleResult::Received { payload } if payload == [3])
        );
    }
}

#[test]
fn wrong_group_does_not_establish_or_consume_a_pending_session() {
    let a = PrivateKey::generate();
    let b = PrivateKey::generate();
    let (alice, bob) = (a.public_key(), b.public_key());
    let sender = SessionManager::with_group_password(a, "one");
    let receiver = SessionManager::with_group_password(b, "two");
    let WriteResult::NeedInit { init, .. } = sender.write_to(bob, vec![1]) else {
        panic!()
    };
    let WriteResult::NeedInit { init: pending, .. } = receiver.write_to(alice, vec![2]) else {
        panic!()
    };
    let data = sender.encrypt_init(&bob, &init).unwrap();
    assert!(matches!(
        receiver.handle_data(&alice, &data),
        HandleResult::Error
    ));
    assert!(receiver.get_session(&alice).is_none());
    let WriteResult::NeedInit { init: retry, .. } = receiver.write_to(alice, vec![3]) else {
        panic!()
    };
    assert_eq!(pending.seq, retry.seq);
}

#[test]
fn competing_acks_release_the_pending_message_exactly_once() {
    let a = PrivateKey::generate();
    let b = PrivateKey::generate();
    let (alice, bob) = (a.public_key(), b.public_key());
    let sender = SessionManager::new(a);
    let receiver = SessionManager::new(b);
    let WriteResult::NeedInit { init, .. } = sender.write_to(bob, vec![42]) else {
        panic!()
    };
    let data = sender.encrypt_init(&bob, &init).unwrap();
    let HandleResult::SendAck { ack, .. } = receiver.handle_data(&alice, &data) else {
        panic!()
    };
    let ack = receiver.encrypt_ack(&alice, &ack).unwrap();
    let barrier = std::sync::Barrier::new(2);
    let deliver = || {
        barrier.wait();
        match sender.handle_data(&bob, &ack) {
            HandleResult::SendBuffered { data, .. } => {
                assert_eq!(data, [42]);
                1
            }
            HandleResult::Ignored => 0,
            _ => panic!("unexpected Ack result"),
        }
    };
    std::thread::scope(|scope| {
        let first = scope.spawn(deliver);
        let second = deliver();
        assert_eq!(first.join().unwrap() + second, 1);
    });
}

#[test]
fn promotion_preserves_advertised_keys_and_derives_secrets_before_returning() {
    use yggdrasil_crypto::box_crypto::precompute;
    let a = PrivateKey::generate();
    let b = PrivateKey::generate();
    let (alice, bob) = (a.public_key(), b.public_key());
    let sender = SessionManager::new(a);
    let receiver = SessionManager::new(b);
    let WriteResult::NeedInit { init: ours, .. } = sender.write_to(bob, vec![1]) else {
        panic!()
    };
    let WriteResult::NeedInit { init: theirs, .. } = receiver.write_to(alice, vec![2]) else {
        panic!()
    };
    let (session, buffer) = sender.session_for_init(&bob, &theirs);
    assert_eq!(buffer.unwrap().data, Some(vec![1]));
    let info = session.read();
    assert_eq!(info.send_pub, ours.current);
    assert_eq!(info.send_priv.public_key(), ours.current);
    assert_eq!(info.next_pub, ours.next);
    assert_eq!(info.next_priv.public_key(), ours.next);
    for (actual, remote, local) in [
        (&info.send_shared, &theirs.current, &info.send_priv),
        (&info.recv_shared, &theirs.current, &info.recv_priv),
        (&info.next_send_shared, &theirs.next, &info.send_priv),
        (&info.next_recv_shared, &theirs.next, &info.recv_priv),
    ] {
        assert!(actual.as_bytes() == precompute(remote, local).as_bytes());
    }
    let (again, buffer) = sender.session_for_init(&bob, &theirs);
    assert!(std::sync::Arc::ptr_eq(&again, &session));
    assert!(buffer.is_none());
}

#[test]
fn rejected_first_update_preserves_pending_data_for_a_valid_handshake() {
    use yggdrasil_session::SessionAck;
    let a = PrivateKey::generate();
    let b = PrivateKey::generate();
    let (alice, bob) = (a.public_key(), b.public_key());
    let sender = SessionManager::new(a);
    let receiver = SessionManager::new(b);
    let WriteResult::NeedInit { init, .. } = sender.write_to(bob, vec![7]) else {
        panic!()
    };
    let WriteResult::NeedInit {
        init: mut remote, ..
    } = receiver.write_to(alice, vec![8])
    else {
        panic!()
    };
    let valid = receiver.encrypt_init(&alice, &remote).unwrap();
    remote.seq = 0; // never a strictly newer sequence
    for frame in [
        receiver.encrypt_init(&alice, &remote).unwrap(),
        receiver
            .encrypt_ack(&alice, &SessionAck::new(remote))
            .unwrap(),
    ] {
        assert!(matches!(
            sender.handle_data(&bob, &frame),
            HandleResult::Ignored
        ));
        assert!(sender.get_session(&bob).is_none());
    }
    let HandleResult::SendAck { buffered_data, .. } = sender.handle_data(&bob, &valid) else {
        panic!()
    };
    assert_eq!(buffered_data, Some(vec![7]));
    assert_eq!(
        sender.get_session(&bob).unwrap().read().recv_pub,
        init.current
    );
}

#[test]
fn session_debug_output_omits_group_material_and_plaintext() {
    use yggdrasil_session::GroupAuth;
    let auth = GroupAuth::new("sensitive");
    let data = b"private payload".to_vec();
    let manager = SessionManager::new(PrivateKey::generate());
    let peer = PrivateKey::generate().public_key();
    let WriteResult::NeedInit { init, .. } = manager.write_to(peer, data.clone()) else {
        panic!()
    };
    let (_, Some(buffer)) = manager.session_for_init(&peer, &init) else {
        panic!()
    };
    let incoming = HandleResult::Received {
        payload: data.clone(),
    };
    let outgoing = HandleResult::SendBuffered {
        dest: peer,
        data: data.clone(),
    };
    let ack = HandleResult::SendAck {
        dest: peer,
        ack: yggdrasil_session::SessionAck::new(init),
        buffered_data: Some(data.clone()),
    };
    let formatted = format!("{auth:?} {buffer:?} {incoming:?} {outgoing:?} {ack:?}");
    assert!(!formatted.contains(&format!("{:?}", auth.preimage())));
    assert!(!formatted.contains(&format!("{data:?}")));
    assert_eq!(buffer.data, Some(data));
}
