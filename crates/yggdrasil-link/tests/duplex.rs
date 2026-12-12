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
