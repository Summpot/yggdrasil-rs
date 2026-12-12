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

#[tokio::test]
async fn standalone_adapter_uses_the_complete_ygg_ws_client_handshake() {
    use tokio_tungstenite::tungstenite::handshake::server::{
        Callback, ErrorResponse, Request, Response,
    };
    use tokio_tungstenite::{MaybeTlsStream, accept_hdr_async};
    use yggdrasil_link::{Link, LinkConfig, LinkError, WebSocketLink};
    use yggdrasil_types::PublicKey;

    struct CheckClientRequest;
    impl Callback for CheckClientRequest {
        fn on_request(self, req: &Request, mut resp: Response) -> Result<Response, ErrorResponse> {
            assert_eq!(req.headers()["sec-websocket-protocol"], "ygg-ws");
            assert_eq!(req.headers()["origin"], "https://example.test");
            assert_eq!(req.uri().path(), "/peer");
            assert!(!req.uri().to_string().contains("private"));
            resp.headers_mut().insert(
                "Sec-WebSocket-Protocol",
                http::HeaderValue::from_static("ygg-ws"),
            );
            Ok(resp)
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let uri = format!(
        "ws://{addr}/peer?origin=https%3A%2F%2Fexample.test&origin=second&password=private"
    );
    let server = async {
        let (tcp, remote) = listener.accept().await.unwrap();
        let ws = accept_hdr_async(MaybeTlsStream::Plain(tcp), CheckClientRequest)
            .await
            .unwrap();
        WebSocketLink::from_accepted(
            ws,
            PublicKey::default(),
            remote,
            addr,
            false,
            LinkConfig::default(),
        )
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        let client = WebSocketLink::connect(&uri, PublicKey::default(), LinkConfig::default());
        let (client, server) = tokio::join!(client, server);
        let client = client.unwrap();
        assert_eq!(client.info().remote_addr, addr);
        assert_eq!(client.info().link_type, "ws");
        let mut reply = client.recv();
        assert!(futures::poll!(&mut reply).is_pending());
        client.send(b"outbound").await.unwrap();
        assert_eq!(server.recv().await.unwrap(), b"outbound");
        server.send(b"inbound").await.unwrap();
        assert_eq!(reply.await.unwrap(), b"inbound");

        let mut pending = client.recv();
        let mut queued = client.recv();
        assert!(futures::poll!(&mut pending).is_pending());
        assert!(futures::poll!(&mut queued).is_pending());
        client.close().await.unwrap();
        assert!(!client.is_connected());
        assert!(matches!(pending.await, Err(LinkError::Closed)));
        assert!(matches!(queued.await, Err(LinkError::Closed)));
        assert!(matches!(server.recv().await, Err(LinkError::Closed)));
        assert!(!server.is_connected());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn the_first_masked_message_can_arrive_with_the_http_upgrade() {
    use tokio::io::{AsyncReadExt, duplex};
    use yggdrasil_link::websocket::accept_ygg_websocket_or_health;
    let headers = b"GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: AAECAwQFBgcICQoLDA0ODw==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: old, ygg-ws\r\n\r\n";
    let frame = [0x82, 0x82, 1, 2, 3, 4, b'o' ^ 1, b'k' ^ 2];
    let all = [headers.as_slice(), frame.as_slice()].concat();
    let (mut client, server) = duplex(16384);
    client.write_all(&all).await.unwrap();
    client.shutdown().await.unwrap();
    let mut ws = accept_ygg_websocket_or_health(server)
        .await
        .unwrap()
        .unwrap();
    let mut payload = [0; 2];
    ws.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"ok");
}

#[tokio::test]
async fn health_request_limit_includes_the_final_header_delimiter() {
    use tokio::io::{AsyncReadExt, duplex};
    use yggdrasil_link::{LinkError, websocket::accept_ygg_websocket_or_health};
    for size in [8192, 8193] {
        let mut message = b"GET /healthz?test=1 HTTP/1.1\r\nX-Test: ".to_vec();
        message.resize(size - 4, b'x');
        message.extend_from_slice(b"\r\n\r\n");
        let (mut client, server) = duplex(16384);
        client.write_all(&message).await.unwrap();
        client.shutdown().await.unwrap();
        let response = accept_ygg_websocket_or_health(server).await;
        if size == 8192 {
            assert!(response.unwrap().is_none());
            let mut bytes = Vec::new();
            client.read_to_end(&mut bytes).await.unwrap();
            assert!(bytes.starts_with(b"HTTP/1.1 200 OK"));
            assert!(bytes.ends_with(b"\r\n\r\nOK"));
        } else {
            assert!(
                matches!(response,Err(LinkError::Protocol(message)) if message=="HTTP headers too large")
            );
        }
    }
}
