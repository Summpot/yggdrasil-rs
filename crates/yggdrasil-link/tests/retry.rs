//! Reconnect behavior is independent from explicit configuration removal.
use std::{sync::Arc, time::Duration};
use tokio::{io::AsyncReadExt, net::TcpListener, time::timeout};
use yggdrasil_link::{Links, perform_handshake};
use yggdrasil_types::PrivateKey;

async fn listener() -> (String, TcpListener) {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    (format!("tcp://{}", tcp.local_addr().unwrap()), tcp)
}

#[tokio::test]
async fn registering_the_same_source_twice_has_one_pending_attempt() {
    let (uri, tcp) = listener().await;
    let links = Arc::new(Links::new(PrivateKey::generate()).0);
    links.start().await.unwrap();
    for _ in 0..2 {
        links.spawn_persistent_peer(uri.clone(), String::new());
    }
    let _first = timeout(Duration::from_secs(3), tcp.accept())
        .await
        .unwrap()
        .unwrap();
    assert!(
        timeout(Duration::from_millis(300), tcp.accept())
            .await
            .is_err()
    );
    links.stop();
}

#[tokio::test]
async fn stopping_cancels_an_unanswered_handshake_across_a_restart() {
    let (uri, tcp) = listener().await;
    let links = Arc::new(Links::new(PrivateKey::generate()).0);
    links.start().await.unwrap();
    links.spawn_persistent_peer(uri, String::new());
    let (mut stream, _) = timeout(Duration::from_secs(3), tcp.accept())
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(3), stream.read_u8())
        .await
        .unwrap()
        .unwrap();
    links.stop();
    links.start().await.unwrap();
    let closed = timeout(Duration::from_secs(2), stream.read_to_end(&mut Vec::new())).await;
    assert!(closed.is_ok(), "stale dial still owns its stream");
    assert!(links.get_links().is_empty());
    links.stop();
}

#[tokio::test]
async fn temporary_disconnect_keeps_configured_retries() {
    let (uri, tcp) = listener().await;
    let (links, mut events) = Links::new(PrivateKey::generate());
    let links = Arc::new(links);
    links.start().await.unwrap();
    links.spawn_persistent_peer(uri.clone(), String::new());
    let remote = PrivateKey::generate();
    timeout(Duration::from_secs(6), async {
        let (mut first, _) = tcp.accept().await.unwrap();
        perform_handshake(&mut first, &remote, 1, &[])
            .await
            .unwrap();
        let first_event = events.recv().await.unwrap();
        assert!(links.disconnect(&uri).unwrap());
        assert!(!links.disconnect(&uri).unwrap());
        assert!(!links.get_links()[0].alive);
        let (mut second, _) = tcp.accept().await.unwrap();
        perform_handshake(&mut second, &remote, 1, &[])
            .await
            .unwrap();
        let second_event = events.recv().await.unwrap();
        assert_ne!(first_event.peer_port, second_event.peer_port);
        assert!(links.has_active_connection(&remote.public_key()));
    })
    .await
    .unwrap();
    links.stop();
}

#[tokio::test]
async fn an_unanswered_retry_cannot_keep_the_manager_alive() {
    let (uri, tcp) = listener().await;
    let links = Arc::new(Links::new(PrivateKey::generate()).0);
    links.start().await.unwrap();
    links.spawn_persistent_peer(uri, String::new());
    let mut stream = timeout(Duration::from_secs(3), async {
        let (mut stream, _) = tcp.accept().await.unwrap();
        stream.read_u8().await.unwrap();
        stream
    })
    .await
    .unwrap();
    let owner = Arc::downgrade(&links);
    drop(links);
    assert!(owner.upgrade().is_none(), "retry still owns manager");
    timeout(Duration::from_secs(2), stream.read_to_end(&mut Vec::new()))
        .await
        .expect("retry still owns the socket")
        .ok();
}
