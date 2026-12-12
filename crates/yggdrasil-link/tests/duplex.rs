//! A queued outgoing frame must not cancel an in-flight read.
use std::time::Duration;
use tokio::io::{AsyncWriteExt, duplex};
use yggdrasil_link::{OutgoingPacket, PeerEvent, PeerHandler, create_peer_channels};
use yggdrasil_types::{PrivateKey, PublicKey};
use yggdrasil_wire::{WirePacketType, read_frame, write_frame_with_payload};

async fn split_at(offset: usize, keepalive: bool) {
    let (local, mut remote) = duplex(512);
    let (tx, rx, events, mut received) = create_peer_channels();
    let key = PublicKey::from([3; 32]);
    let peer = PeerHandler::new(local, PrivateKey::generate(), key, 42, rx, events);
    let mut running = std::pin::pin!(peer.run());
    let payload = vec![0; 128];
    let mut frame = Vec::new();
    write_frame_with_payload(&mut frame, WirePacketType::ProtoBloomFilter, &payload)
        .await
        .unwrap();

    remote.write_all(&frame[..offset]).await.unwrap();
    assert!(futures::poll!(&mut running).is_pending());
    if keepalive {
        let sent = tokio::select! {
            result = &mut running => panic!("premature disconnect: {result:?}"),
            frame = tokio::time::timeout(Duration::from_secs(6),read_frame(&mut remote)) => frame.unwrap().unwrap(),
        };
        assert_eq!(sent.packet_type, WirePacketType::KeepAlive);
        assert!(sent.payload.is_empty());
    } else {
        tx.send(OutgoingPacket {
            packet_type: WirePacketType::Dummy,
            payload: vec![9, 8],
        })
        .await
        .unwrap();
        assert!(futures::poll!(&mut running).is_pending());
        let sent = tokio::time::timeout(Duration::from_secs(1), read_frame(&mut remote))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sent.packet_type, WirePacketType::Dummy);
        assert_eq!(sent.payload, [9, 8]);
    }

    remote.write_all(&frame[offset..]).await.unwrap();
    remote.shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), running)
        .await
        .unwrap()
        .unwrap();
    match received.try_recv().unwrap() {
        PeerEvent::BloomFilter { from, data } => {
            assert_eq!(from, key);
            assert_eq!(data, payload, "at offset {offset}");
        }
        event => panic!("expected bloom frame at offset {offset}, got {event:?}"),
    }
    assert!(
        matches!(received.try_recv().unwrap(),PeerEvent::Disconnected{key:k,peer_port:42,error:Some(_)} if k==key)
    );
    assert!(received.try_recv().is_err());
}

#[tokio::test]
async fn outbound_during_a_partial_length_prefix() {
    split_at(1, false).await;
}

#[tokio::test]
async fn outbound_during_a_partial_body() {
    for offset in [2, 3, 10, 130] {
        split_at(offset, false).await;
    }
}

#[tokio::test]
async fn keepalive_during_a_partial_body() {
    split_at(20, true).await;
}

#[tokio::test]
async fn reply_signs_the_remote_requester_then_our_key_and_assigned_port() {
    use yggdrasil_wire::{RouterSigReq, RouterSigRes, WireDecode, WireEncode};
    let (local, mut remote) = duplex(512);
    let (_tx, rx, events, mut received) = create_peer_channels();
    let requester = PrivateKey::generate().public_key();
    let local_key = PrivateKey::generate();
    let parent = local_key.public_key();
    let peer = PeerHandler::new(local, local_key, requester, 77, rx, events);
    let req = RouterSigReq::new(9, 5);
    let mut request = vec![];
    req.wire_encode(&mut request).unwrap();
    write_frame_with_payload(&mut remote, WirePacketType::ProtoSigReq, &request)
        .await
        .unwrap();
    remote.shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), peer.run())
        .await
        .unwrap()
        .unwrap();
    let frame = read_frame(&mut remote).await.unwrap();
    assert_eq!(frame.packet_type, WirePacketType::ProtoSigRes);
    let response = RouterSigRes::wire_decode(&mut frame.payload.as_slice()).unwrap();
    assert_eq!(response.req, req);
    assert_eq!(response.port, 77);
    assert!(response.check(&requester, &parent));
    assert!(!response.check(&parent, &requester));
    assert!(
        matches!(received.try_recv().unwrap(),PeerEvent::SigRequest{from, req:r} if from==requester && r==req)
    );
}

#[tokio::test]
async fn malformed_or_unsigned_control_data_cannot_reach_the_router() {
    use yggdrasil_types::Signature;
    use yggdrasil_wire::{
        PathNotify, PathNotifyInfo, RouterAnnounce, RouterSigReq, RouterSigRes, WireEncode,
    };
    let (local, mut remote) = duplex(4096);
    let (_tx, rx, events, mut received) = create_peer_channels();
    let peer = PrivateKey::generate();
    let key = peer.public_key();
    let handler = PeerHandler::new(local, PrivateKey::generate(), key, 5, rx, events);
    for kind in [
        WirePacketType::ProtoSigReq,
        WirePacketType::ProtoSigRes,
        WirePacketType::ProtoPathLookup,
        WirePacketType::ProtoPathNotify,
        WirePacketType::ProtoPathBroken,
        WirePacketType::ProtoAnnounce,
        WirePacketType::Traffic,
    ] {
        write_frame_with_payload(&mut remote, kind, &[])
            .await
            .unwrap();
    }
    let res = RouterSigRes::signed(RouterSigReq::new(1, 2), 0, &key, &peer);
    let announcement = RouterAnnounce {
        key,
        parent: key,
        sig: res.psig,
        sig_res: res,
    };
    let mut info = PathNotifyInfo {
        seq: 3,
        path: vec![4],
        sig: Signature::default(),
    };
    info.sign(&peer);
    let notify = PathNotify {
        path: vec![2],
        watermark: 5,
        source: key,
        dest: key,
        info,
    };
    let mut ann_payload = Vec::new();
    announcement.wire_encode(&mut ann_payload).unwrap();
    let mut path_payload = Vec::new();
    notify.wire_encode(&mut path_payload).unwrap();
    for (ty, mut bytes) in [
        (WirePacketType::ProtoAnnounce, ann_payload),
        (WirePacketType::ProtoPathNotify, path_payload),
    ] {
        *bytes.last_mut().unwrap() ^= 1;
        write_frame_with_payload(&mut remote, ty, &bytes)
            .await
            .unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        write_frame_with_payload(&mut remote, ty, &bytes)
            .await
            .unwrap();
    }
    remote.shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), handler.run())
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(received.try_recv().unwrap(),PeerEvent::Announce{from,announce} if from==key && announce==announcement)
    );
    assert!(
        matches!(received.try_recv().unwrap(),PeerEvent::PathNotify{from,notify:n} if from==key && n==notify)
    );
    assert!(matches!(
        received.try_recv().unwrap(),
        PeerEvent::Disconnected { .. }
    ));
    assert!(received.try_recv().is_err());
}

#[tokio::test]
async fn only_first_signature_response_consumes_the_elapsed_time() {
    use yggdrasil_wire::{RouterSigReq, RouterSigRes, WireEncode};
    let (local, mut remote) = duplex(1024);
    let (tx, rx, events, mut received) = create_peer_channels();
    let peer = PrivateKey::generate();
    let key = peer.public_key();
    let us = PrivateKey::generate();
    let req = RouterSigReq::new(4, 6);
    let mut payload = Vec::new();
    req.wire_encode(&mut payload).unwrap();
    tx.send(OutgoingPacket {
        packet_type: WirePacketType::ProtoSigReq,
        payload,
    })
    .await
    .unwrap();
    let res = RouterSigRes::signed(req, 34, &us.public_key(), &peer);
    let handler = PeerHandler::new(local, us, key, 76, rx, events);
    let mut run = std::pin::pin!(handler.run());
    assert!(futures::poll!(&mut run).is_pending());
    assert_eq!(
        read_frame(&mut remote).await.unwrap().packet_type,
        WirePacketType::ProtoSigReq
    );
    tokio::time::sleep(Duration::from_millis(2)).await;
    let mut payload = Vec::new();
    res.wire_encode(&mut payload).unwrap();
    for _ in 0..2 {
        write_frame_with_payload(&mut remote, WirePacketType::ProtoSigRes, &payload)
            .await
            .unwrap();
    }
    remote.shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), run)
        .await
        .unwrap()
        .unwrap();
    for expected_zero in [false, true] {
        assert!(
            matches!(received.try_recv().unwrap(),PeerEvent::SigResponse{from,res:r,rtt}
            if from==key && r==res && rtt.is_zero()==expected_zero)
        );
    }
}

#[tokio::test]
async fn failed_keepalive_flush_notifies_disconnect_even_if_reads_stay_pending() {
    let (reader, _open) = duplex(64);
    let (writer, closed) = duplex(64);
    drop(closed);
    let stream = tokio::io::join(reader, writer);
    let (_tx, rx, events, mut received) = create_peer_channels();
    let key = PublicKey::from([3; 32]);
    let peer = PeerHandler::new(stream, PrivateKey::generate(), key, 42, rx, events);
    tokio::time::timeout(Duration::from_secs(5), peer.run())
        .await
        .expect("lost write half must retire this peer")
        .unwrap();
    assert!(matches!(received.try_recv().unwrap(),
        PeerEvent::Disconnected{key:k,peer_port:42,error:Some(_)} if k==key));
    assert!(received.try_recv().is_err());
}
