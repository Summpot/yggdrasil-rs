//! Only manager-owned connection setup has a deadline. Existing streams
//! and caller-owned byte streams have their own lifecycle.
use std::{sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{advance, pause, resume, timeout};
use yggdrasil_link::{LinkConfig, LinkError, Links, VersionMetadata};
use yggdrasil_types::PrivateKey;

async fn expire_setup() {
    pause();
    advance(LinkConfig::default().timeout + Duration::from_secs(1)).await;
    // Let both the timer driver and the operation observe the deadline.
    tokio::task::yield_now().await;
    resume();
}

#[tokio::test]
async fn stalled_inbound_handshake_is_retired_without_losing_the_listener() {
    let (server, mut events) = Links::new(PrivateKey::generate());
    let server = Arc::new(server);
    server.start().await.unwrap();
    let port = server.listen_uri("tcp://127.0.0.1:0").await.unwrap();
    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let header = timeout(
        Duration::from_secs(3),
        VersionMetadata::decode(&mut client, &[]),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(header.public_key, *server.public_key());
    expire_setup().await;
    let mut buf = [0; 1];
    assert_eq!(
        timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert!(events.try_recv().is_err());
    assert!(server.get_links().is_empty());

    let mut healthy = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let key = PrivateKey::generate();
    let bytes = VersionMetadata::with_key(key.public_key(), 1)
        .encode(&key, &[])
        .unwrap();
    healthy.write_all(&bytes).await.unwrap();
    let event = timeout(Duration::from_secs(3), events.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(event.public_key, key.public_key());
    server.stop();
}

#[tokio::test]
async fn a_silent_proxy_cannot_hold_a_persistent_attempt_forever() {
    let (client, mut events) = Links::new(PrivateKey::generate());
    let client = Arc::new(client);
    client.start().await.unwrap();
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("socks://{}/local.invalid:1", proxy.local_addr().unwrap());
    client.spawn_persistent_peer(uri.clone(), String::new());
    let accept = || async {
        let (mut stream, _) = proxy.accept().await.unwrap();
        let mut hello = [0; 3];
        stream.read_exact(&mut hello).await.unwrap();
        assert_eq!(hello, [5, 1, 0]);
        stream
    };
    let mut first = timeout(Duration::from_secs(3), accept()).await.unwrap();
    expire_setup().await;
    assert_eq!(
        timeout(Duration::from_secs(2), first.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    let snapshot = client.get_links();
    assert_eq!(snapshot.len(), 1);
    assert_eq!(snapshot[0].info.uri, uri);
    assert_eq!(
        snapshot[0].info.last_error,
        Some(LinkError::Timeout.to_string())
    );
    assert!(!snapshot[0].alive);
    assert!(events.try_recv().is_err());
    pause();
    advance(Duration::from_secs(3)).await;
    resume();
    let _second = timeout(Duration::from_secs(3), accept()).await.unwrap();
    client.stop();
}
