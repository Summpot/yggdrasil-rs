//! URI behavior shared by config peers, admin mutations and the listener factory.
use std::{sync::Arc, time::Duration};

use yggdrasil_link::{LinkError, LinkType, Links, parse_link_uri_options};
use yggdrasil_types::PrivateKey;

#[test]
fn options_keep_query_order_and_url_decoding() {
    let hex = |byte: u8| hex::encode([byte; 32]);
    let uri = format!(
        "tcp://127.0.0.1:123?priority=255&priority=0&password=old&password=a+b%26c%3D%2B&\
         sni=first&sni=127.0.0.2&origin=a&origin=b&key={}&unknown=ok&key={}&maxbackoff=0.125m",
        hex(1),
        hex(2)
    );
    let opts = parse_link_uri_options(&uri).unwrap();
    assert_eq!(opts.password, b"a b&c=+");
    assert_eq!(opts.priority, 0);
    assert_eq!(opts.origin.as_deref(), Some("b"));
    assert_eq!(opts.tls_sni.as_deref(), Some("first"));
    assert_eq!(opts.max_backoff, Duration::from_millis(7500));
    assert_eq!(opts.pinned_keys.len(), 2);
    assert_eq!(opts.pinned_keys[0].as_bytes(), &[1; 32]);
    assert_eq!(opts.pinned_keys[1].as_bytes(), &[2; 32]);
}

#[test]
fn option_limits_apply_after_decoding() {
    let parse = |query: &str| parse_link_uri_options(&format!("tls://127.0.0.1:1?{query}"));
    assert!(parse(&format!("password={}", "%40".repeat(64))).is_ok());
    assert!(matches!(
        parse(&format!("password={}", "%40".repeat(65))),
        Err(LinkError::PasswordInvalid)
    ));
    assert!(matches!(
        parse("priority=256&priority=1"),
        Err(LinkError::PriorityInvalid)
    ));
    assert!(matches!(parse("key=AB"), Err(LinkError::PinnedKeyInvalid)));
    assert_eq!(
        parse("maxbackoff=5000ms").unwrap().max_backoff,
        Duration::from_secs(5)
    );
    assert!(parse("sni=127.0.0.1").unwrap().tls_sni.is_none());
}

#[test]
fn finite_backoff_outside_duration_range_is_invalid() {
    assert!(matches!(
        parse_link_uri_options("tcp://127.0.0.1:1?maxbackoff=18446744073709551616s"),
        Err(LinkError::MaxBackoffInvalid)
    ));
}

#[tokio::test]
async fn listen_accepts_mixed_case_but_dial_uses_original_scheme() {
    let (links, _rx) = Links::new(PrivateKey::generate());
    let links = Arc::new(links);
    links.start().await.unwrap();
    let uri = "TcP://127.0.0.1:0?priority=2";
    let port = links.listen_uri(uri).await.unwrap();
    assert_ne!(port, 0);
    let err = links
        .connect_uri(uri, "", LinkType::Persistent, 0, &[])
        .await
        .unwrap_err();
    assert!(matches!(err, LinkError::Protocol(message) if message == "unsupported protocol: TcP"));
    links.stop();
}

#[tokio::test]
async fn uri_overrides_nonempty_credentials_and_nonzero_priority_only() {
    for (params, password, expected) in [
        ("password=&priority=0", b"one".as_slice(), 8),
        ("password=one&priority=4", b"two", 4),
    ] {
        let (a, mut inbound) = Links::new(PrivateKey::generate());
        let (b, mut outbound) = Links::new(PrivateKey::generate());
        let a = Arc::new(a);
        a.start().await.unwrap();
        b.start().await.unwrap();
        let port = a
            .listen_uri("tcp://127.0.0.1:0?password=one&priority=2")
            .await
            .unwrap();
        let uri = format!("tcp://127.0.0.1:{port}?{params}");
        tokio::time::timeout(Duration::from_secs(5), async {
            b.connect_uri(&uri, "", LinkType::Persistent, 8, password)
                .await
                .unwrap();
            assert_eq!(inbound.recv().await.unwrap().priority, expected);
            assert_eq!(outbound.recv().await.unwrap().priority, expected);
            assert_eq!(b.get_links()[0].info.uri, uri);
        })
        .await
        .unwrap();
        a.stop();
        b.stop();
    }
}

#[tokio::test]
async fn a_url_inside_the_query_cannot_be_mistaken_for_a_scheme() {
    let (links, _rx) = Links::new(PrivateKey::generate());
    let links = Arc::new(links);
    let uri = "tcp:host?password=redacted&origin=http://example";
    for result in [
        links.listen_uri(uri).await.unwrap_err(),
        links
            .connect_uri(uri, "", LinkType::Persistent, 0, &[])
            .await
            .unwrap_err(),
    ] {
        assert!(!result.to_string().contains("redacted"));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn interface_peers_do_not_require_a_multithread_runtime() {
    let (a, _incoming) = Links::new(PrivateKey::generate());
    let (b, _outgoing) = Links::new(PrivateKey::generate());
    let a = Arc::new(a);
    a.start().await.unwrap();
    b.start().await.unwrap();
    let port = a.listen_uri("tcp://127.0.0.1:0").await.unwrap();
    let uri = format!("tcp://127.0.0.1:{port}");
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        b.connect_uri(&uri, "not/a/device", LinkType::Persistent, 0, &[]),
    )
    .await
    .unwrap();
    // A failed device bind must never fall through to an unbound dial.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    assert!(matches!(result, Err(LinkError::Io(_))));
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    assert_eq!(&result.unwrap(), a.public_key());
    a.stop();
    b.stop();
}

#[tokio::test]
async fn every_network_dialer_checks_the_remote_key_before_publication() {
    for scheme in ["tcp", "tls", "ws", "wss", "quic"] {
        let (a, _incoming) = Links::new(PrivateKey::generate());
        let (b, mut outgoing) = Links::new(PrivateKey::generate());
        let a = Arc::new(a);
        a.start().await.unwrap();
        b.start().await.unwrap();
        let port = a
            .listen_uri(&format!("{scheme}://127.0.0.1:0"))
            .await
            .unwrap();
        let wrong = hex::encode(b.public_key().as_bytes());
        let uri = format!("{scheme}://127.0.0.1:{port}?key={wrong}");
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            b.connect_uri(&uri, "", LinkType::Persistent, 0, &[]),
        )
        .await
        .unwrap();
        assert!(
            matches!(result, Err(LinkError::PinnedKey)),
            "{scheme}: {result:?}"
        );
        assert!(outgoing.try_recv().is_err());
        assert!(b.get_links().is_empty());
        a.stop();
        b.stop();
    }
}

#[tokio::test]
async fn direct_tls_dial_accepts_binary_passwords_without_a_uri_roundtrip() {
    let (a, mut incoming) = Links::new(PrivateKey::generate());
    let (b, _outgoing) = Links::new(PrivateKey::generate());
    let a = Arc::new(a);
    a.start().await.unwrap();
    b.start().await.unwrap();
    let password = b"\0\xff?&";
    let mut addr: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
    addr.set_port(a.listen(addr, "if0", password).await.unwrap());
    tokio::time::timeout(Duration::from_secs(5), async {
        let key = b
            .connect(addr, "", LinkType::Ephemeral, 6, password)
            .await
            .unwrap();
        assert_eq!(&key, a.public_key());
        assert_eq!(incoming.recv().await.unwrap().priority, 6);
        let info = &b.get_links()[0].info;
        assert_eq!(info.uri, format!("tls://{addr}"));
        assert_eq!(info.link_type, LinkType::Ephemeral);
    })
    .await
    .unwrap();
    a.stop();
    b.stop();
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn missing_source_device_never_contacts_the_proxy() {
    use tokio::net::TcpListener;
    let (links, _rx) = Links::new(PrivateKey::generate());
    links.start().await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for scheme in ["socks", "sockstls"] {
        let uri = format!(
            "{scheme}://{}/test.invalid:1",
            listener.local_addr().unwrap()
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! {
                result = links.connect_uri(&uri, "not/a/device", LinkType::Persistent, 0, &[]) =>
                    assert!(matches!(result, Err(LinkError::Io(_))), "{scheme} returned {result:?}"),
                _ = listener.accept() => panic!("{scheme} opened an unbound socket"),
            }
        }).await.unwrap();
    }
    links.stop();
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn missing_source_device_never_opens_a_quic_connection() {
    let (listener, _rx) = Links::new(PrivateKey::generate());
    let listener = Arc::new(listener);
    let (dialer, _rx) = Links::new(PrivateKey::generate());
    listener.start().await.unwrap();
    dialer.start().await.unwrap();
    let port = listener.listen_uri("quic://127.0.0.1:0").await.unwrap();
    let uri = format!("quic://127.0.0.1:{port}");
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        dialer.connect_uri(&uri, "not/a/device", LinkType::Persistent, 0, &[]),
    )
    .await
    .unwrap();
    assert!(matches!(result, Err(LinkError::Io(_))), "{result:?}");
    listener.stop();
    dialer.stop();
}
