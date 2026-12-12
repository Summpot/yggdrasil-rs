//! Track the aliases and bound addresses of each running accept loop.
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::net::TcpStream;
use yggdrasil_link::{LinkError, Links, LinksListenerFactory};
use yggdrasil_multicast::ListenerFactory;
use yggdrasil_types::PrivateKey;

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
