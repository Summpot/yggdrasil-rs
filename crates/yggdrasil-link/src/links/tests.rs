use super::*;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn test_links_creation() {
    // Install the ring crypto provider for rustls (required for tests)
    let _ = rustls::crypto::ring::default_provider().install_default();

    let private_key = PrivateKey::generate();
    let (links, _rx) = Links::new(private_key);

    assert!(!links.is_running());

    links.start().await.unwrap();
    assert!(links.is_running());

    links.stop();
    assert!(!links.is_running());
}

#[tokio::test]
async fn test_empty_uri_is_rejected() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let private_key = PrivateKey::generate();
    let (links, _rx) = Links::new(private_key);
    let links = Arc::new(links);

    let err = links
        .connect_uri("", "", LinkType::Persistent, 0, &[])
        .await
        .unwrap_err();
    assert!(matches!(err, LinkError::EmptyUri));

    let err = links.listen_uri("").await.unwrap_err();
    assert!(matches!(err, LinkError::EmptyUri));
}

async fn started_pair() -> (
    Arc<Links>,
    Arc<Links>,
    mpsc::UnboundedReceiver<PeerConnectedEvent>,
    mpsc::UnboundedReceiver<PeerConnectedEvent>,
) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (a, rx_a) = Links::new(PrivateKey::generate());
    let (b, rx_b) = Links::new(PrivateKey::generate());
    let a = Arc::new(a);
    let b = Arc::new(b);
    a.start().await.unwrap();
    b.start().await.unwrap();
    (a, b, rx_a, rx_b)
}

async fn assert_loopback_scheme(scheme: &str) {
    let (a, b, mut rx_a, mut rx_b) = started_pair().await;
    let listen = format!("{scheme}://127.0.0.1:0");
    let port = a.listen_uri(&listen).await.expect("listen");
    let connect = format!("{scheme}://127.0.0.1:{port}");
    let key = b
        .connect_uri(&connect, "", LinkType::Persistent, 0, &[])
        .await
        .expect("connect");
    assert_eq!(&key, a.public_key());
    tokio::time::timeout(Duration::from_secs(5), rx_a.recv())
        .await
        .expect("inbound event")
        .expect("inbound peer");
    tokio::time::timeout(Duration::from_secs(5), rx_b.recv())
        .await
        .expect("outbound event")
        .expect("outbound peer");
    assert!(a.has_active_connection(b.public_key()));
    assert!(b.has_active_connection(a.public_key()));
    a.stop();
    b.stop();
}

#[tokio::test]
async fn tcp_loopback_listen_connect() {
    assert_loopback_scheme("tcp").await;
}

#[tokio::test]
async fn tls_loopback_listen_connect() {
    assert_loopback_scheme("tls").await;
}

#[tokio::test]
async fn ws_loopback_listen_connect() {
    assert_loopback_scheme("ws").await;
}

#[tokio::test]
async fn wss_loopback_listen_connect() {
    assert_loopback_scheme("wss").await;
}

#[tokio::test]
async fn quic_loopback_listen_connect() {
    assert_loopback_scheme("quic").await;
}

#[tokio::test]
async fn socks_listen_is_unsupported() {
    let (a, _b, _rx_a, _rx_b) = started_pair().await;
    let err = a.listen_uri("socks://127.0.0.1:0").await.unwrap_err();
    assert!(
        err.to_string().contains("SOCKS listener not supported"),
        "{err}"
    );
    a.stop();
}

// Accept only the one destination created for this test, even if some
// other local process connects to the loopback socket.
async fn run_socks5_stub(listener: TcpListener, port: u16) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
    let (mut client, _) = listener.accept().await.unwrap();
    let mut greeting = [0; 3];
    client.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    client.write_all(&[5, 0]).await.unwrap();

    let mut request = [0; 10];
    client.read_exact(&mut request).await.unwrap();
    assert_eq!(request[..8], [5, 1, 0, 1, 127, 0, 0, 1]);
    assert_eq!(request[8..], port.to_be_bytes());
    let mut target = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    client
        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
        .await
        .unwrap();
    copy_bidirectional(&mut client, &mut target).await.unwrap();
}

async fn assert_proxy_loopback(scheme: &str, transport: &str) {
    let (a, b, mut rx_a, mut rx_b) = started_pair().await;
    let port = a
        .listen_uri(&format!("{transport}://127.0.0.1:0"))
        .await
        .unwrap();
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!(
        "{scheme}://{}/127.0.0.1:{port}",
        proxy.local_addr().unwrap()
    );
    let exchange = async {
        let key = b
            .connect_uri(&uri, "", LinkType::Persistent, 0, &[])
            .await
            .unwrap();
        assert_eq!(&key, a.public_key());
        assert_eq!(&rx_a.recv().await.unwrap().public_key, b.public_key());
        assert_eq!(&rx_b.recv().await.unwrap().public_key, a.public_key());
        assert!(a.has_active_connection(b.public_key()));
        assert!(b.has_active_connection(a.public_key()));
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::select! {
            _ = run_socks5_stub(proxy, port) => panic!("proxy closed during peering"),
            _ = exchange => {}
        }
    })
    .await
    .expect("peering through proxy");
    a.stop();
    b.stop();
}

#[tokio::test]
async fn socks_loopback_via_stub() {
    assert_proxy_loopback("socks", "tcp").await;
}

#[tokio::test]
async fn sockstls_loopback_via_stub() {
    assert_proxy_loopback("sockstls", "tls").await;
}

#[cfg(unix)]
#[tokio::test]
async fn unix_loopback_listen_connect() {
    let (a, b, mut rx_a, mut rx_b) = started_pair().await;
    let path = std::env::temp_dir().join(format!(
        "ygg-unix-{}-{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let uri = format!("unix://{}", path.display());
    a.listen_uri(&uri).await.expect("unix listen");
    let key = b
        .connect_uri(&uri, "", LinkType::Persistent, 0, &[])
        .await
        .expect("unix connect");
    assert_eq!(&key, a.public_key());
    tokio::time::timeout(Duration::from_secs(5), rx_a.recv())
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), rx_b.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(a.has_active_connection(b.public_key()));
    a.stop();
    b.stop();
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn pinned_key_match_succeeds_mismatch_fails() {
    let (a, b, mut rx_a, mut rx_b) = started_pair().await;
    let port = a.listen_uri("tcp://127.0.0.1:0").await.unwrap();
    let good = format!(
        "tcp://127.0.0.1:{port}?key={}",
        hex::encode(a.public_key().as_bytes())
    );
    let key = b
        .connect_uri(&good, "", LinkType::Persistent, 0, &[])
        .await
        .expect("matching pin");
    assert_eq!(&key, a.public_key());
    let _ = tokio::time::timeout(Duration::from_secs(5), rx_a.recv())
        .await
        .expect("inbound");
    let _ = tokio::time::timeout(Duration::from_secs(5), rx_b.recv())
        .await
        .expect("outbound");
    a.stop();
    b.stop();

    let (a, b, _rx_a, _rx_b) = started_pair().await;
    let port = a.listen_uri("tcp://127.0.0.1:0").await.unwrap();
    let wrong = PrivateKey::generate().public_key();
    let bad = format!(
        "tcp://127.0.0.1:{port}?key={}",
        hex::encode(wrong.as_bytes())
    );
    let err = b
        .connect_uri(&bad, "", LinkType::Persistent, 0, &[])
        .await
        .unwrap_err();
    assert!(
        matches!(err, LinkError::PinnedKey),
        "expected pinned-key error after handshake, got {err}"
    );
    a.stop();
    b.stop();
}

#[tokio::test]
async fn stop_listener_rejects_new_connects() {
    let (a, b, _rx_a, _rx_b) = started_pair().await;
    let listen = "tcp://127.0.0.1:0";
    let port = a.listen_uri(listen).await.unwrap();
    assert!(
        a.stop_listener(listen),
        "stop_listener should match listen URI"
    );
    let connect = format!("tcp://127.0.0.1:{port}");
    let err = b
        .connect_uri(&connect, "", LinkType::Persistent, 0, &[])
        .await
        .unwrap_err();
    assert!(
        !matches!(err, LinkError::PinnedKey),
        "connect after stop_listener must fail: {err}"
    );
    a.stop();
    b.stop();
}

async fn http_get(addr: &str, path: &str) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, text.into_owned())
}

#[tokio::test]
async fn ws_listener_answers_health_and_healthz() {
    let (a, _b, _rx_a, _rx_b) = started_pair().await;
    let port = a.listen_uri("ws://127.0.0.1:0").await.unwrap();
    let addr = format!("127.0.0.1:{port}");
    let (status, body) = http_get(&addr, "/health").await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("OK"), "{body}");
    let (status, body) = http_get(&addr, "/healthz").await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("OK"), "{body}");
    a.stop();
}
