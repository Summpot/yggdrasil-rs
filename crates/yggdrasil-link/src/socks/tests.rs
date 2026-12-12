use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

#[test]
fn parse_socks_basic() {
    let t = parse_socks_uri("socks://127.0.0.1:1080/192.0.2.1:12345").unwrap();
    assert_eq!(t.proxy, "127.0.0.1:1080".parse().unwrap());
    assert_eq!(t.dest_host, "192.0.2.1");
    assert_eq!(t.dest_port, 12345);
    assert!(t.auth.is_none());
}

#[test]
fn parse_socks_auth_and_ipv6_dest() {
    let t = parse_socks_uri("sockstls://user:secret@10.0.0.1:9050/[::1]:1234").unwrap();
    assert_eq!(t.proxy, "10.0.0.1:9050".parse().unwrap());
    assert_eq!(t.dest_host, "::1");
    assert_eq!(t.dest_port, 1234);
    assert_eq!(
        t.auth.as_ref().map(|(u, p)| (u.as_str(), p.as_str())),
        Some(("user", "secret"))
    );
}

#[tokio::test]
async fn socks5_connect_no_auth_ipv4() {
    let (mut client, mut server) = duplex(1024);
    let server_task = tokio::spawn(async move {
        let mut buf = [0u8; 3];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, &[0x05, 0x01, 0x00]);
        server.write_all(&[0x05, 0x00]).await.unwrap();
        let mut req = [0u8; 10];
        server.read_exact(&mut req).await.unwrap();
        assert_eq!(req[0], 0x05);
        assert_eq!(req[1], 0x01);
        assert_eq!(req[3], 0x01);
        assert_eq!(&req[4..8], &[127, 0, 0, 1]);
        assert_eq!(&req[8..10], &1234u16.to_be_bytes());
        server
            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
    });
    socks5_connect(&mut client, "127.0.0.1", 1234, None)
        .await
        .unwrap();
    server_task.await.unwrap();
}

#[tokio::test]
async fn authenticated_connect_forwards_the_hostname_and_preserves_tunnel_data() {
    let (mut client, mut proxy) = duplex(1024);
    // Accept the method and credentials, return a domain address, then
    // immediately send the first byte of the tunnel.
    proxy
        .write_all(b"\x05\x02\x01\x00\x05\x00\x00\x03\x03abc\x00\x10!")
        .await
        .unwrap();
    proxy.shutdown().await.unwrap();
    socks5_connect(&mut client, "host.test", 443, Some(("me", "pw")))
        .await
        .unwrap();
    assert_eq!(client.read_u8().await.unwrap(), b'!');
    client.shutdown().await.unwrap();
    let mut sent = Vec::new();
    proxy.read_to_end(&mut sent).await.unwrap();
    assert_eq!(
        sent,
        b"\x05\x01\x02\x01\x02me\x02pw\x05\x01\x00\x03\x09host.test\x01\xbb"
    );
}

#[tokio::test]
async fn ipv6_connect_consumes_exactly_the_bound_address_and_port() {
    let (mut client, mut proxy) = duplex(1024);
    let ip = std::net::Ipv6Addr::LOCALHOST.octets();
    proxy.write_all(&[5, 0, 5, 0, 0, 4]).await.unwrap();
    proxy.write_all(&ip).await.unwrap();
    proxy.write_all(&[0, 42, 99]).await.unwrap();
    proxy.shutdown().await.unwrap();
    socks5_connect(&mut client, "::1", 1234, None)
        .await
        .unwrap();
    assert_eq!(client.read_u8().await.unwrap(), 99);
    client.shutdown().await.unwrap();
    let mut sent = Vec::new();
    proxy.read_to_end(&mut sent).await.unwrap();
    assert_eq!(sent[..7], [5, 1, 0, 5, 1, 0, 4]);
    assert_eq!(sent[7..23], ip);
    assert_eq!(sent[23..], 1234u16.to_be_bytes());
}

#[tokio::test]
async fn reject_method_changes_and_invalid_credentials_before_connect() {
    let pair = Some(("me", "pw"));
    let long = "x".repeat(256);
    for (reply, auth, method, expected) in [
        ([4, 0], None, 0, "invalid SOCKS version"),
        ([5, 2], None, 0, "SOCKS proxy requires authentication"),
        (
            [5, 0],
            pair,
            2,
            "SOCKS proxy rejected username/password auth",
        ),
        (
            [5, 2],
            Some((long.as_str(), "pw")),
            2,
            "SOCKS credentials too long",
        ),
        (
            [5, 2],
            Some(("me", long.as_str())),
            2,
            "SOCKS credentials too long",
        ),
    ] {
        let (mut client, mut proxy) = duplex(1024);
        proxy.write_all(&reply).await.unwrap();
        proxy.shutdown().await.unwrap();
        let result = socks5_connect(&mut client, "test.invalid", 1, auth).await;
        assert!(matches!(result, Err(LinkError::Protocol(message)) if message == expected));
        client.shutdown().await.unwrap();
        let mut sent = Vec::new();
        proxy.read_to_end(&mut sent).await.unwrap();
        assert_eq!(sent, [5, 1, method]);
    }
}

#[tokio::test]
async fn rejected_or_truncated_connect_never_establishes_a_tunnel() {
    for reply in [
        &[5, 0, 5, 2, 0, 1][..],
        &[5, 0, 5, 0, 0, 8],
        &[5, 0, 5, 0, 0, 3, 2, 1],
        &[5, 0, 5, 0, 0, 4, 0, 1],
        &[5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 1],
        &[5, 0, 4, 0, 0, 1, 0, 0, 0, 0, 1, 1],
    ] {
        let (mut client, mut proxy) = duplex(1024);
        proxy.write_all(reply).await.unwrap();
        proxy.shutdown().await.unwrap();
        assert!(
            socks5_connect(&mut client, "test.invalid", 1, None)
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn failed_authentication_never_sends_the_destination() {
    let (mut client, mut proxy) = duplex(1024);
    proxy.write_all(&[5, 2, 1, 1]).await.unwrap();
    proxy.shutdown().await.unwrap();
    let result = socks5_connect(&mut client, "test.invalid", 1, Some(("me", "pw"))).await;
    assert!(
        matches!(result, Err(LinkError::Protocol(message)) if message == "SOCKS authentication failed")
    );
    client.shutdown().await.unwrap();
    let mut sent = Vec::new();
    proxy.read_to_end(&mut sent).await.unwrap();
    assert_eq!(sent, b"\x05\x01\x02\x01\x02me\x02pw");
}
