//! The HTTP request for a peering WebSocket must not carry its handshake secret.
use std::{sync::Arc, time::Duration};

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use yggdrasil_link::{LinkType, Links};
use yggdrasil_types::PrivateKey;

#[tokio::test]
async fn upgrade_keeps_the_proxy_route_and_omits_password_parameters() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (client, _events) = Links::new(PrivateKey::generate());
    let client = Arc::new(client);
    client.start().await.unwrap();
    let uri = format!(
        "ws://{}/proxy%2froute?x=one%20two&password=first_secret&x=three+four&%70assword=second_secret&origin=https%3A%2F%2Fexample.test",
        listener.local_addr().unwrap()
    );
    let inspect = async {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        let mut request = String::new();
        while !request.ends_with("\r\n\r\n") {
            if stream.read_line(&mut request).await.unwrap() == 0 {
                break;
            }
        }
        stream
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        request
    };
    let (result, request) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            client.connect_uri(&uri, "", LinkType::Persistent, 0, &[]),
            inspect
        )
    })
    .await
    .unwrap();
    assert!(result.is_err());
    assert!(!request.contains("first_secret"));
    assert!(!request.contains("second_secret"));
    assert!(request.starts_with(
        "GET /proxy%2froute?x=one%20two&x=three+four&origin=https%3A%2F%2Fexample.test HTTP/1.1\r\n"
    ));
    let lower = request.to_ascii_lowercase();
    assert!(lower.contains("\r\norigin: https://example.test\r\n"));
    assert!(lower.contains("\r\nsec-websocket-protocol: ygg-ws\r\n"));
}

#[tokio::test]
async fn password_is_still_used_by_the_peer_handshake_and_original_identity() {
    for scheme in ["ws", "wss"] {
        let (a, mut incoming) = Links::new(PrivateKey::generate());
        let a = Arc::new(a);
        let (b, _outgoing) = Links::new(PrivateKey::generate());
        a.start().await.unwrap();
        b.start().await.unwrap();
        let port = a
            .listen_uri(&format!("{scheme}://127.0.0.1:0?password=x%26y"))
            .await
            .unwrap();
        let uri = format!("{scheme}://127.0.0.1:{port}?password=x%26y&priority=7");
        tokio::time::timeout(Duration::from_secs(5), async {
            b.connect_uri(&uri, "", LinkType::Persistent, 0, &[])
                .await
                .unwrap();
            let accepted = incoming.recv().await.unwrap();
            assert_eq!(accepted.priority, 7);
            assert_eq!(&accepted.public_key, b.public_key());
        })
        .await
        .unwrap();
        assert_eq!(b.get_links()[0].info.uri, uri);
        a.stop();
        b.stop();
    }
}
