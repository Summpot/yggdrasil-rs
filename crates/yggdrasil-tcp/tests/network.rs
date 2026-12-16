use std::{io, net::SocketAddr, time::Duration};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{sleep, timeout};
use yggdrasil_tcp::{Network, Node, NodeConfig};

const LIMIT: Duration = Duration::from_secs(25);

async fn peer(uri: &str) -> Network {
    let cfg = NodeConfig {
        peers: vec![uri.to_owned()],
        ..NodeConfig::generate()
    };
    Network::start(&cfg).await.unwrap()
}

async fn direct() -> (Network, Network) {
    let server = Network::start(&NodeConfig {
        listen: vec!["tcp://127.0.0.1:0".into()],
        ..NodeConfig::generate()
    })
    .await
    .unwrap();
    let client = peer(&format!(
        "tcp://{}",
        server.node().links().get_listeners()[0]
    ))
    .await;
    (client, server)
}

#[tokio::test]
async fn concurrent_connections_preserve_bytes_half_close_and_addresses() {
    timeout(LIMIT, async {
        let (client, server) = direct().await;
        let listener = server.listen(7000).unwrap();
        let addr = listener.local_addr();
        assert_eq!(addr, SocketAddr::from((server.address(), 7000)));
        let exchange = async |byte: u8| {
            let mut conn = client.connect(addr).await.unwrap();
            assert_eq!(conn.peer_addr(), addr);
            assert_eq!(conn.local_addr().ip(), client.address());
            let body = vec![byte; 160_000 + usize::from(byte)];
            conn.write_all(&body).await.unwrap();
            conn.shutdown().await.unwrap();
            let mut response = Vec::new();
            conn.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, body);
            conn.local_addr()
        };
        let echo = || async {
            let mut conn = listener.accept().await.unwrap();
            assert_eq!(conn.local_addr(), addr);
            assert_eq!(conn.peer_addr().ip(), client.address());
            let mut data = Vec::new();
            conn.read_to_end(&mut data).await.unwrap();
            conn.write_all(&data).await.unwrap();
            conn.shutdown().await.unwrap();
            conn.peer_addr()
        };
        let (a, b, c, d) = tokio::join!(exchange(14), exchange(29), echo(), echo());
        assert_ne!(a, b);
        assert!((a == c && b == d) || (a == d && b == c));
        drop(listener);
        client.shutdown().await;
        server.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn through_a_relay_with_no_direct_link_or_host_routes() {
    timeout(LIMIT, async {
        let (relay, mut incoming) = Node::start(&NodeConfig {
            listen: vec!["tcp://127.0.0.1:0".into()],
            ..NodeConfig::generate()
        })
        .await
        .unwrap();
        let uri = format!("tcp://{}", relay.links().get_listeners()[0]);
        let (a, b) = tokio::join!(peer(&uri), peer(&uri));
        let listener = b.listen(0).unwrap();
        assert_ne!(listener.local_addr().port(), 0);
        let (one, two) = tokio::join!(a.connect(listener.local_addr()), listener.accept());
        let (mut one, mut two) = (one.unwrap(), two.unwrap());
        one.write_all(b"data").await.unwrap();
        let mut data = [0; 4];
        two.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"data");
        assert!(
            !a.node()
                .links()
                .has_active_connection(b.node().core().public_key())
        );
        assert!(
            relay
                .links()
                .has_active_connection(b.node().core().public_key())
        );
        assert!(
            relay
                .links()
                .has_active_connection(a.node().core().public_key())
        );
        assert!(relay.core().sessions().list_sessions().is_empty());
        assert!(incoming.try_recv().is_err());
        let waiting = async {
            let mut buf = [0; 1];
            one.read(&mut buf).await.unwrap_err().kind()
        };
        let stop = async {
            tokio::task::yield_now().await;
            a.shutdown().await;
        };
        let (error, _) = tokio::join!(waiting, stop);
        assert_eq!(error, io::ErrorKind::NotConnected);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn closing_a_listener_wakes_accepts_and_cannot_close_a_replacement() {
    timeout(LIMIT, async {
        let network = Network::start(&NodeConfig::generate()).await.unwrap();
        let old = network.listen(7000).unwrap();
        assert!(matches!(network.listen(7000), Err(e) if e.kind() == io::ErrorKind::AddrInUse));
        let wait = old.accept();
        let stop = async {
            tokio::task::yield_now().await;
            old.close();
        };
        assert!(tokio::join!(wait, stop).0.is_err());
        let new = network.listen(7000).unwrap();
        drop(old);
        assert!(network.listen(7000).is_err());
        network.shutdown().await;
        assert!(new.accept().await.is_err());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn invalid_destinations_fail_locally_and_cancellation_leaves_the_network_usable() {
    let network = Network::start(&NodeConfig::generate()).await.unwrap();
    for addr in [
        "127.0.0.1:1",
        "[::1]:7000",
        "[2001:db8::2]:7000",
        "[200::2]:0",
        "[200::2%1]:80",
    ] {
        let result = network.connect(addr.parse().unwrap()).await;
        assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::InvalidInput));
    }
    assert!(
        network
            .connect((network.address(), 1).into())
            .await
            .is_err()
    );
    for _ in 0..3 {
        let remote = "[200::2]:7000".parse().unwrap();
        assert!(
            timeout(Duration::from_millis(5), network.connect(remote))
                .await
                .is_err()
        );
    }
    let pending = network.listen(0).unwrap();
    let stop = async {
        sleep(Duration::from_millis(5)).await;
        drop(network);
    };
    let (accepted, _) = timeout(LIMIT, async { tokio::join!(pending.accept(), stop) })
        .await
        .unwrap();
    assert!(accepted.is_err());
}

#[tokio::test]
async fn rebind_preserves_active_streams_and_reserves_outbound_ports() {
    timeout(LIMIT, async {
        let (client, server) = direct().await;
        let first = server.listen(7000).unwrap();
        let addr = first.local_addr();
        let (one, two) = tokio::join!(client.connect(addr), first.accept());
        let (mut one, mut two) = (one.unwrap(), two.unwrap());
        assert!(matches!(client.listen(one.local_addr().port()), Err(e) if e.kind() == io::ErrorKind::AddrInUse));
        first.close();
        let replacement = server.listen(7000).unwrap();
        drop(first);
        let (three, four) = tokio::join!(client.connect(addr), replacement.accept());
        let (mut three, mut four) = (three.unwrap(), four.unwrap());
        one.write_u8(1).await.unwrap();
        three.write_u8(3).await.unwrap();
        assert_eq!(two.read_u8().await.unwrap(), 1);
        assert_eq!(four.read_u8().await.unwrap(), 3);
    })
    .await
    .unwrap();
}
