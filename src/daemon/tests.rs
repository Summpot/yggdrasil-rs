use super::*;
use std::sync::Arc;
use tokio::net::TcpListener;

#[tokio::test]
async fn shutdown_and_signal_errors_both_release_the_admin_port() {
    for fail in [false, true] {
        let addr = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let config = NodeConfig {
            admin_listen: format!("tcp://{addr}"),
            if_name: "none".to_owned(),
            multicast_interfaces: vec![],
            listen: vec![],
            peers: vec![],
            ..NodeConfig::generate()
        };
        let result = run_until(config, async {
            // Even an immediately ready shutdown must be observed.
            if fail {
                Err(std::io::Error::other("signal setup failed"))
            } else {
                Ok(())
            }
        })
        .await;
        if fail {
            assert_eq!(result.unwrap_err().to_string(), "signal setup failed");
        } else {
            result.unwrap();
        }
        TcpListener::bind(addr)
            .await
            .expect("admin server still running");
    }
}

#[tokio::test]
async fn admin_debug_callbacks_do_not_retain_their_core() {
    let (node, _) = Node::start(&NodeConfig::generate()).await.unwrap();
    let admin = yggdrasil::AdminServer::new("none", node.core().clone());
    admin::attach(&admin, &node);
    let core_ref = Arc::downgrade(node.core());
    drop(admin);
    node.shutdown().await;
    assert!(core_ref.upgrade().is_none());
}

#[tokio::test]
async fn loopback_peers_exchange_nodeinfo_through_the_live_router() {
    use std::time::Duration;
    use yggdrasil_link::LinkType;
    let config = |name| NodeConfig {
        node_info: Some(serde_json::json!({"name":name})),
        group_password: "loopback-test".into(),
        ..NodeConfig::generate()
    };
    let (ca, cb) = (config("alice"), config("bob"));
    let (a, _incoming_a) = Node::start(&ca).await.unwrap();
    let (b, mut incoming_b) = Node::start(&cb).await.unwrap();
    let (alice, bob) = (a.core(), b.core());
    let (outbound, inbound) = (a.links(), b.links());
    let admin = yggdrasil::AdminServer::new("none", Arc::clone(bob));
    admin::attach(&admin, &b);
    let port = inbound.listen_uri("tcp://127.0.0.1:0").await.unwrap();
    let uri = format!("tcp://127.0.0.1:{port}");
    tokio::time::timeout(Duration::from_secs(12), async {
        let remote = outbound
            .connect_uri(&uri, "", LinkType::Ephemeral, 0, &[])
            .await
            .unwrap();
        assert_eq!(remote, *bob.public_key());

        let ready = |node: &Node| {
            let lock = node.router();
            let router = lock.read();
            router.routing_entry_count() == 2
                && router.get_root_and_path(alice.public_key()).0
                    == router.get_root_and_path(bob.public_key()).0
        };
        while !ready(&a) || !ready(&b) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut raw = [0; 40];
        raw[0] = 0x6a;
        raw[6] = 59; // No Next Header
        raw[7] = 64;
        raw[8..24].copy_from_slice(alice.address().as_bytes());
        raw[24..40].copy_from_slice(bob.address().as_bytes());
        a.sender()
            .send_ipv6(yggdrasil::Ipv6Packet::parse(&raw).unwrap());
        assert_eq!(incoming_b.recv().await.unwrap(), raw);

        assert_eq!(
            alice.request_remote_nodeinfo(remote).await.unwrap(),
            bob.node_info()
        );
        assert_eq!(
            bob.request_remote_nodeinfo(*alice.public_key())
                .await
                .unwrap(),
            alice.node_info()
        );
        assert_eq!(
            alice.request_debug_self(remote).await.unwrap()["key"],
            hex::encode(remote.as_bytes())
        );
        assert_eq!(
            alice.request_debug_peers(remote).await.unwrap(),
            alice.public_key().as_bytes()
        );
        let tree = alice.request_debug_tree(remote).await.unwrap();
        for key in [alice.public_key(), bob.public_key()] {
            assert!(
                tree.chunks_exact(key.as_bytes().len())
                    .any(|p| p == key.as_bytes())
            );
        }
        assert!(incoming_b.try_recv().is_err(), "proto packet reached TUN");
        assert!(outbound.has_active_connection(&remote));
        assert!(inbound.has_active_connection(alice.public_key()));
        assert!(outbound.disconnect(&uri).unwrap());
        while inbound.has_active_connection(alice.public_key()) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("peer events did not complete");
    a.shutdown().await;
    b.shutdown().await;
}
