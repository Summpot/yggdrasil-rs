use super::*;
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
async fn stopping_links_and_dropping_the_owners_releases_all_runtime_state() {
    let config = NodeConfig::generate();
    let core = Arc::new(Core::new(&config).unwrap());
    let routing = Arc::new(RoutingRuntime::new(Arc::clone(&core)));
    let mut tasks = JoinSet::new();
    let (links, incoming) = peers::start(&mut tasks, &config, Arc::clone(&routing), vec![])
        .await
        .unwrap();
    let core_ref = Arc::downgrade(&core);
    let routing_ref = Arc::downgrade(&routing);
    let links_ref = Arc::downgrade(&links);
    links.stop();
    drop((core, routing, links, incoming));
    tasks.shutdown().await;
    assert!(
        links_ref.upgrade().is_none(),
        "event receiver retained the sender"
    );
    assert!(
        routing_ref.upgrade().is_none(),
        "maintenance or session callback retained routing"
    );
    assert!(core_ref.upgrade().is_none(), "routing retained core");
}

#[test]
fn admin_debug_callbacks_do_not_retain_their_core() {
    let core = Arc::new(Core::new(&NodeConfig::generate()).unwrap());
    let routing = Arc::new(RoutingRuntime::new(Arc::clone(&core)));
    let admin = yggdrasil::AdminServer::new("none", Arc::clone(&core));
    admin::attach(&admin, &routing, None);
    let core_ref = Arc::downgrade(&core);
    drop((admin, routing, core));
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
    let alice = Arc::new(Core::new(&ca).unwrap());
    let bob = Arc::new(Core::new(&cb).unwrap());
    let a = Arc::new(RoutingRuntime::new(Arc::clone(&alice)));
    let b = Arc::new(RoutingRuntime::new(Arc::clone(&bob)));
    let mut tasks = JoinSet::new();
    let (outbound, _incoming_a) = peers::start(&mut tasks, &ca, Arc::clone(&a), vec![])
        .await
        .unwrap();
    let (inbound, mut incoming_b) = peers::start(&mut tasks, &cb, Arc::clone(&b), vec![])
        .await
        .unwrap();
    let admin = yggdrasil::AdminServer::new("none", Arc::clone(&bob));
    admin::attach(&admin, &b, Some(&inbound));
    let port = inbound.listen_uri("tcp://127.0.0.1:0").await.unwrap();
    let uri = format!("tcp://127.0.0.1:{port}");
    tokio::time::timeout(Duration::from_secs(12), async {
        let remote = outbound
            .connect_uri(&uri, "", LinkType::Ephemeral, 0, &[])
            .await
            .unwrap();
        assert_eq!(remote, *bob.public_key());

        let ready = |node: &RoutingRuntime| {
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
        a.send_ipv6(yggdrasil::Ipv6Packet::parse(&raw).unwrap());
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
        let port_a = outbound.get_links()[0].info.peer_port;
        let port_b = inbound.get_links()[0].info.peer_port;
        assert!(a.is_current(&remote, port_a));
        assert!(b.is_current(alice.public_key(), port_b));
        assert!(outbound.disconnect(&uri).unwrap());
        while a.is_current(&remote, port_a) || b.is_current(alice.public_key(), port_b) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!inbound.has_active_connection(alice.public_key()));
    })
    .await
    .expect("peer events did not complete");
    inbound.stop();
    outbound.stop();
    tasks.shutdown().await;
}
