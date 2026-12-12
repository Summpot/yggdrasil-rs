//! Exercise public stream adoption without a network or a running daemon.
use std::{net::SocketAddr, time::Duration};
use tokio::io::{DuplexStream, duplex};
use yggdrasil_link::{LinkError, LinkType, Links, perform_handshake};
use yggdrasil_types::{PrivateKey, PublicKey};

async fn connect(links: &Links, stream: DuplexStream, uri: &str) -> Result<PublicKey, LinkError> {
    let addr = SocketAddr::from(([127, 0, 0, 1], 1));
    links
        .adopt_stream(
            stream,
            uri.into(),
            "test",
            addr,
            addr,
            "iface",
            LinkType::Ephemeral,
            3,
            b"secret",
            true,
        )
        .await
}

async fn remote(stream: &mut DuplexStream, key: &PrivateKey) {
    perform_handshake(stream, key, 5, b"secret").await.unwrap();
}

#[tokio::test]
async fn concurrent_handshakes_cannot_replace_the_same_uri() {
    let (links, mut events) = Links::new(PrivateKey::generate());
    links.start().await.unwrap();
    let (a, mut peer_a) = duplex(4096);
    let (b, mut peer_b) = duplex(4096);
    let first = PrivateKey::generate();
    let second = PrivateKey::generate();
    // Both connection attempts pass the idle check before either remote replies.
    let (a, b, _, _) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(biased;
            connect(&links, a, "opaque endpoint"), connect(&links, b, "opaque endpoint"),
            remote(&mut peer_a, &first), remote(&mut peer_b, &second))
    })
    .await
    .unwrap();
    let winner = match (a, b) {
        (Ok(key), Err(LinkError::Protocol(_))) | (Err(LinkError::Protocol(_)), Ok(key)) => key,
        results => panic!("expected exactly one registered peer, got {results:?}"),
    };
    let connected = events.try_recv().unwrap();
    assert!(events.try_recv().is_err());
    assert_eq!(connected.public_key, winner);
    assert_eq!(connected.priority, 5);
    assert_eq!(links.connection_count(), 1);
    assert_eq!(links.get_links()[0].info.remote_key, winner);
}

#[tokio::test]
async fn a_handshake_cannot_survive_a_stop_and_restart() {
    let (links, mut events) = Links::new(PrivateKey::generate());
    links.start().await.unwrap();
    let (a, mut peer) = duplex(4096);
    let key = PrivateKey::generate();
    let (result, _) = tokio::join!(biased; connect(&links, a, "endpoint"), async {
        links.stop();
        links.start().await.unwrap();
        remote(&mut peer, &key).await;
    });
    assert!(result.is_err());
    assert!(events.try_recv().is_err());
    assert_eq!(links.connection_count(), 0);
}

#[tokio::test]
async fn pins_and_the_current_allowlist_must_both_match() {
    let (links, mut events) = Links::new(PrivateKey::generate());
    links.start().await.unwrap();
    let key = PrivateKey::generate();
    let other = PrivateKey::generate().public_key();
    for (pin, allowed, success) in [
        (other, key.public_key(), false),
        (key.public_key(), other, false),
        (key.public_key(), key.public_key(), true),
    ] {
        let uri = format!("tcp://127.0.0.1:1?key={}", hex::encode(pin.as_bytes()));
        let (a, mut peer) = duplex(4096);
        let (result, _) = tokio::join!(biased; connect(&links, a, &uri), async {
            links.set_allowed_keys(vec![allowed]);
            remote(&mut peer, &key).await;
        });
        assert_eq!(result.is_ok(), success);
        assert_eq!(events.try_recv().is_ok(), success);
        assert_eq!(links.connection_count(), usize::from(success));
    }
}

#[tokio::test]
async fn old_ports_cannot_retire_a_replacement_connection() {
    let (links, mut events) = Links::new(PrivateKey::generate());
    links.start().await.unwrap();
    let key = PrivateKey::generate();
    let (a, mut old) = duplex(4096);
    let (connected, _) = tokio::join!(connect(&links, a, "one"), remote(&mut old, &key));
    connected.unwrap();
    let first = events.try_recv().unwrap();
    let (b, mut duplicate) = duplex(4096);
    let (result, _) = tokio::join!(connect(&links, b, "two"), remote(&mut duplicate, &key));
    assert!(result.is_err());
    assert!(events.try_recv().is_err());
    links.cleanup_connection(&first.public_key, first.peer_port, None);
    assert!(links.get_links().is_empty());

    let (c, mut new) = duplex(4096);
    let (connected, _) = tokio::join!(connect(&links, c, "one"), remote(&mut new, &key));
    connected.unwrap();
    let second = events.try_recv().unwrap();
    assert_ne!(second.peer_port, first.peer_port);
    links.cleanup_connection(&first.public_key, first.peer_port, Some("stale".into()));
    assert!(links.has_active_connection(&second.public_key));
    assert!(links.get_links()[0].info.last_error.is_none());
}

#[tokio::test]
async fn an_unrelated_option_cannot_disable_stream_pins() {
    let pinned = PrivateKey::generate().public_key();
    let uri = format!(
        "tcp://127.0.0.1:1?priority=999&key={}",
        hex::encode(pinned.as_bytes())
    );
    for (uri, malformed) in [(uri.as_str(), false), ("tcp://127.0.0.1:1?key=xyz", true)] {
        let (links, mut events) = Links::new(PrivateKey::generate());
        links.start().await.unwrap();
        let (stream, mut peer) = duplex(4096);
        let key = PrivateKey::generate();
        let (result, _) = tokio::join!(
            connect(&links, stream, uri),
            perform_handshake(&mut peer, &key, 5, b"secret")
        );
        if malformed {
            assert!(matches!(result, Err(LinkError::PinnedKeyInvalid)));
        } else {
            assert!(matches!(result, Err(LinkError::PinnedKey)));
        }
        assert!(events.try_recv().is_err());
        assert_eq!(links.connection_count(), 0);
    }
}

#[tokio::test]
async fn the_stream_records_its_own_round_trip_before_notifying_routing() {
    use yggdrasil_link::{OutgoingPacket, PeerEvent};
    use yggdrasil_wire::{
        RouterSigReq, RouterSigRes, WireEncode, WirePacketType, read_frame,
        write_frame_with_payload,
    };

    let (links, mut events) = Links::new(PrivateKey::generate());
    links.start().await.unwrap();
    let key = PrivateKey::generate();
    let (local, mut peer) = duplex(4096);
    tokio::time::timeout(Duration::from_secs(5), async {
        let (result, _) = tokio::join!(
            connect(&links, local, "connection"),
            remote(&mut peer, &key)
        );
        result.unwrap();
        let mut event = events.recv().await.unwrap();
        let request = RouterSigReq::new(9, 13);
        let mut payload = Vec::new();
        request.wire_encode(&mut payload).unwrap();
        event
            .outgoing_tx
            .send(OutgoingPacket {
                packet_type: WirePacketType::ProtoSigReq,
                payload,
            })
            .await
            .unwrap();
        assert_eq!(
            read_frame(&mut peer).await.unwrap().packet_type,
            WirePacketType::ProtoSigReq
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
        // The peer assigned us a different port than we assigned it.
        let response = RouterSigRes::signed(request, 91, links.public_key(), &key);
        assert_ne!(response.port, event.peer_port);
        let mut bytes = Vec::new();
        response.wire_encode(&mut bytes).unwrap();
        write_frame_with_payload(&mut peer, WirePacketType::ProtoSigRes, &bytes)
            .await
            .unwrap();
        let PeerEvent::SigResponse { rtt, .. } = event.event_rx.recv().await.unwrap() else {
            panic!("missing response");
        };
        assert!(rtt.as_micros() > 0);
        assert_eq!(links.get_links()[0].rtt_us, rtt.as_micros() as u64);

        // The public update hook retains its legacy key-only fallback.
        links.update_rtt(&key.public_key(), 91, Duration::from_micros(345));
        assert_eq!(links.get_links()[0].rtt_us, 345);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_websocket_upgrade_cannot_cross_a_manager_restart() {
    use tokio::net::TcpListener;
    use yggdrasil_link::websocket::accept_ygg_websocket;
    let (links, mut events) = Links::new(PrivateKey::generate());
    links.start().await.unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("ws://{}/", tcp.local_addr().unwrap());
    let key = PrivateKey::generate();
    let (result, _) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            links.connect_uri(&uri, "", LinkType::Persistent, 0, &[]),
            async {
                let (stream, _) = tcp.accept().await.unwrap();
                links.stop();
                links.start().await.unwrap();
                let mut ws = accept_ygg_websocket(stream).await.unwrap();
                // It is valid to retire the attempt before any peer metadata is sent.
                let _ = perform_handshake(&mut ws, &key, 0, &[]).await;
            }
        )
    })
    .await
    .unwrap();
    assert!(
        result.is_err(),
        "stale transport registered in the new manager"
    );
    assert!(events.try_recv().is_err());
    assert_eq!(links.connection_count(), 0);
    links.stop();
}
