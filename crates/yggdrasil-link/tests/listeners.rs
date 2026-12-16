//! Track the aliases and bound addresses of each running accept loop.
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::net::TcpStream;
use yggdrasil_link::{LinkError, Links, LinksListenerFactory};
use yggdrasil_types::PrivateKey;
use yggdrasil_types::discovery::ListenerFactory;

fn manager() -> Arc<Links> {
    Arc::new(Links::new(PrivateKey::generate()).0)
}

#[tokio::test]
async fn one_stop_retires_every_alias_and_the_bound_address() {
    let links = manager();
    links.start().await.unwrap();
    for protocol in ["tcp", "tls", "ws", "wss", "quic"] {
        let uri = format!("{protocol}://127.0.0.1:0?password=test");
        let port = links.listen_uri(&uri).await.unwrap();
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        assert_eq!(links.get_listeners(), vec![addr]);
        assert!(links.stop_listener(&uri));
        assert!(links.get_listeners().is_empty(), "{protocol}");
        assert!(!links.stop_listener(&addr.to_string()));
        assert!(!links.stop_listener(&format!("{protocol}://{addr}")));
    }
    links.stop();
}

#[tokio::test]
async fn stop_restart_keeps_the_next_generation_independent() {
    let links = manager();
    let uri = "tcp://127.0.0.1:0";
    assert!(matches!(
        links.listen_uri(uri).await,
        Err(LinkError::Protocol(_))
    ));
    for _ in 0..3 {
        links.start().await.unwrap();
        assert!(links.start().await.is_err());
        let port = links.listen_uri(uri).await.unwrap();
        assert_eq!(links.get_listeners().len(), 1);
        assert_eq!(links.get_listeners()[0].port(), port);
        links.stop();
        links.stop();
        assert!(links.get_listeners().is_empty());
        assert!(!links.stop_listener(uri));
    }
}

#[tokio::test]
async fn distinct_interface_names_survive_each_others_refresh() {
    let links = manager();
    links.start().await.unwrap();
    let bind = SocketAddr::from(([127, 0, 0, 1], 0));
    let _first = links.listen(bind, "lan0", &[]).await.unwrap();
    let second = links.listen(bind, "lan01", &[]).await.unwrap();
    assert!(links.stop_listener("lan0"));
    let addr = SocketAddr::from(([127, 0, 0, 1], second));
    assert_eq!(links.get_listeners(), vec![addr]);
    tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    assert!(links.stop_listener("lan01"));
    links.stop();
}

#[tokio::test]
async fn multicast_stop_releases_the_socket_before_rebinding() {
    let links = manager();
    links.start().await.unwrap();
    let factory = LinksListenerFactory::new(Arc::clone(&links));
    let mut addr = "[::1]:0".parse().unwrap();
    let port = factory.listen(addr, "lo", b"secret", 10).await.unwrap();
    addr.set_port(port);
    factory.stop_listener("lo").await;
    let rebound = factory.listen(addr, "lo", b"secret", 10).await.unwrap();
    assert_eq!(port, rebound);
    factory.stop_listener("lo").await;
    links.stop();
}

#[tokio::test]
async fn multicast_retirement_only_closes_sockets_from_the_same_factory() {
    let links = manager();
    links.start().await.unwrap();
    let a = LinksListenerFactory::new(Arc::clone(&links));
    let b = LinksListenerFactory::new(Arc::clone(&links));
    let addr = "[::1]:0".parse().unwrap();
    let first = a.listen(addr, "lan", b"", 0).await.unwrap();
    let second = b.listen(addr, "lan", b"", 0).await.unwrap();
    let direct = links.listen(addr.into(), "lan", b"").await.unwrap();
    let configured = links
        .listen_uri("tcp://[::1]:0?tag=other|lan")
        .await
        .unwrap();
    let ports = || {
        let mut ports = links
            .get_listeners()
            .into_iter()
            .map(|addr| addr.port())
            .collect::<Vec<_>>();
        ports.sort_unstable();
        ports
    };

    a.stop_listener("lan").await;
    let mut remaining = [second, direct, configured];
    remaining.sort_unstable();
    assert_eq!(ports(), remaining);
    assert!(!ports().contains(&first));
    b.stop_listener("lan").await;
    assert!(links.stop_listener("tcp://[::1]:0?tag=other|lan"));
    assert_eq!(ports(), [direct]);
    assert!(links.stop_listener("lan"));
    assert!(links.get_listeners().is_empty());
    links.stop();
}

#[tokio::test]
async fn idle_listeners_do_not_keep_the_manager_alive() {
    let links = manager();
    links.start().await.unwrap();
    for scheme in ["tcp", "tls", "ws", "wss", "quic"] {
        links
            .listen_uri(&format!("{scheme}://127.0.0.1:0"))
            .await
            .unwrap();
    }
    let weak = Arc::downgrade(&links);
    drop(links);
    assert!(weak.upgrade().is_none());
}

#[tokio::test]
async fn stopping_a_listener_cancels_its_incomplete_handshakes() {
    use tokio::io::AsyncReadExt;
    let links = manager();
    links.start().await.unwrap();
    let uri = "tcp://127.0.0.1:0";
    let port = links.listen_uri(uri).await.unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), stream.read_u8())
        .await
        .unwrap()
        .unwrap();
    let weak = Arc::downgrade(&links);
    assert!(links.stop_listener(uri));
    drop(links);
    assert!(weak.upgrade().is_none(), "pending peer kept manager alive");
    let closed =
        tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut Vec::new())).await;
    assert!(closed.is_ok(), "handshake still owns the socket");
}

#[tokio::test]
async fn listener_priority_preserves_transport_specific_defaults() {
    use yggdrasil_link::LinkType;
    for (scheme, expected) in [("tcp", 7), ("tls", 3), ("ws", 7), ("wss", 7), ("quic", 7)] {
        let (a, mut incoming) = Links::new(PrivateKey::generate());
        let a = Arc::new(a);
        let (b, _outgoing) = Links::new(PrivateKey::generate());
        a.start().await.unwrap();
        b.start().await.unwrap();
        let uri = format!("{scheme}://127.0.0.1:0?priority=7&password=abc");
        let port = a.listen_uri(&uri).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            b.connect_uri(
                &format!("{scheme}://127.0.0.1:{port}"),
                "",
                LinkType::Ephemeral,
                3,
                b"abc",
            )
            .await
            .unwrap();
            let accepted = incoming.recv().await.unwrap();
            assert_eq!(accepted.priority, expected, "{scheme}");
            assert!(a.stop_listener(&uri));
            assert!(a.has_active_connection(b.public_key()));
        })
        .await
        .unwrap();
        b.stop();
        a.stop();
    }
}

#[cfg(unix)]
#[tokio::test]
async fn unix_listener_survives_a_competing_bind_and_can_restart() {
    let dir = std::env::temp_dir().join(format!("ygg-owner-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("peer.sock");
    let uri = format!("unix://{}", path.display());
    let first = manager();
    let second = manager();
    first.start().await.unwrap();
    second.start().await.unwrap();
    first.listen_uri(&uri).await.unwrap();
    for _ in 0..3 {
        assert!(matches!(
            second.listen_uri(&uri).await,
            Err(LinkError::Io(e)) if e.kind() == std::io::ErrorKind::AddrInUse
        ));
        assert!(first.stop_listener(&uri));
        first.listen_uri(&uri).await.unwrap();
    }
    first.stop();
    second.stop();
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(dir).unwrap();
}
