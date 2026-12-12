use super::*;
use std::time::Duration;
use yggdrasil_types::PrivateKey;

fn server_with_core() -> (AdminServer, Arc<crate::Core>) {
    let core = Arc::new(crate::Core::with_private_key(PrivateKey::generate()).unwrap());
    let server = AdminServer::new("none", Arc::clone(&core));
    server.setup_handlers();
    (server, core)
}

fn assert_go_names(body: &serde_json::Value) {
    let text = body.to_string();
    assert!(
        !text.contains("publicKey"),
        "old camelCase publicKey present: {text}"
    );
    assert!(
        !text.contains("ipAddress"),
        "old camelCase ipAddress present: {text}"
    );
    assert!(!text.contains("\"URI\""), "old URI present: {text}");
    assert!(!text.contains("RXBytes"), "old RXBytes present: {text}");
    assert!(!text.contains("buildName"), "old buildName present: {text}");
}

async fn req(
    server: &AdminServer,
    name: &str,
    args: Option<serde_json::Value>,
) -> serde_json::Value {
    let response = server
        .handle_request(&AdminRequest {
            name: name.to_string(),
            arguments: args,
            keepalive: false,
        })
        .await;
    assert_eq!(
        response.status, "success",
        "{:?} {:?}",
        name, response.error
    );
    response.response.expect("response body")
}

#[tokio::test]
async fn get_nodeinfo_local() {
    let (server, core) = server_with_core();
    let request = AdminRequest {
        name: "getNodeInfo".to_string(),
        arguments: None,
        keepalive: false,
    };
    let response = server.handle_request(&request).await;
    assert_eq!(response.status, "success");
    let body = response.response.unwrap();
    let hex_key = hex::encode(core.public_key().as_bytes());
    assert!(
        body.get(&hex_key).is_some(),
        "local nodeinfo keyed by hex public key, got {body}"
    );
    assert!(body.get("self").is_none());
}

#[tokio::test]
async fn admin_json_uses_go_field_names() {
    let (server, core) = server_with_core();
    server.set_tun_info(Some("ygg0".into()), Some(1280), true);
    server.set_multicast_interfaces(vec![MulticastInterfaceState {
        name: "eth0".into(),
        address: "[fe80::1]:9001".into(),
        beacon: true,
        listen: true,
        password: false,
    }]);

    let self_body = req(&server, "getSelf", None).await;
    assert_go_names(&self_body);
    assert!(self_body.get("key").is_some());
    assert!(self_body.get("address").is_some());
    assert!(self_body.get("build_name").is_some());
    assert!(self_body.get("build_version").is_some());
    assert!(self_body.get("routing_entries").is_some());
    let parsed: crate::admin::responses::GetSelfResponse =
        serde_json::from_value(self_body.clone()).unwrap();
    assert_eq!(parsed.public_key, hex::encode(core.public_key().as_bytes()));
    assert!(parsed.subnet.ends_with("/64/64"), "{}", parsed.subnet);
    assert_eq!(self_body.as_object().unwrap().len(), 6);

    let peers = req(&server, "getPeers", None).await;
    assert_go_names(&peers);
    assert!(peers.get("peers").is_some());
    let _: crate::admin::responses::GetPeersResponse = serde_json::from_value(peers).unwrap();

    let tree = req(&server, "getTree", None).await;
    assert_go_names(&tree);
    assert!(tree.get("tree").is_some());
    let _: crate::admin::responses::GetTreeResponse = serde_json::from_value(tree).unwrap();

    let paths = req(&server, "getPaths", None).await;
    assert_go_names(&paths);
    assert!(paths.get("paths").is_some());
    let _: crate::admin::responses::GetPathsResponse = serde_json::from_value(paths).unwrap();

    let sessions = req(&server, "getSessions", None).await;
    assert_go_names(&sessions);
    assert!(sessions.get("sessions").is_some());
    let _: crate::admin::responses::GetSessionsResponse = serde_json::from_value(sessions).unwrap();

    let tun = req(&server, "getTUN", None).await;
    assert_go_names(&tun);
    assert_eq!(tun["mtu"], 1280);
    assert_eq!(tun["enabled"], true);
    let _: crate::admin::responses::GetTUNResponse = serde_json::from_value(tun).unwrap();

    let nodeinfo = req(&server, "getNodeInfo", None).await;
    assert_go_names(&nodeinfo);
    let hex_key = hex::encode(core.public_key().as_bytes());
    assert!(nodeinfo.get(&hex_key).is_some());

    let mc = req(&server, "getMulticastInterfaces", None).await;
    assert_go_names(&mc);
    assert_eq!(mc["multicast_interfaces"][0]["name"], "eth0");
    let _: crate::admin::responses::GetMulticastInterfacesResponse =
        serde_json::from_value(mc).unwrap();
}

#[tokio::test]
async fn multicast_handler_reads_current_interfaces_in_name_order() {
    let (server, _) = server_with_core();
    let catalog = server.get_handler_list();
    let source = Arc::new(RwLock::new(Vec::new()));
    let live = Arc::clone(&source);
    server.add_multicast_handler(move |_| live.read().clone());
    assert_eq!(catalog, server.get_handler_list());
    let command = "getMulticastInterfaces";
    assert_eq!(
        req(&server, command, None).await["multicast_interfaces"],
        serde_json::json!([])
    );
    for name in ["z", "a"] {
        source.write().push(MulticastInterfaceState {
            name: name.into(),
            address: "-".into(),
            beacon: false,
            listen: true,
            password: true,
        });
    }
    let reply = req(&server, command, None).await;
    assert_eq!(reply["multicast_interfaces"][0]["name"], "a");
    assert_eq!(reply["multicast_interfaces"][1]["name"], "z");
    source.write().clear();
    assert_eq!(
        req(&server, command, None).await["multicast_interfaces"],
        serde_json::json!([])
    );
}

#[tokio::test]
async fn get_tree_and_paths_come_from_router_state() {
    let (server, core) = server_with_core();
    let mut router = Router::new(
        core.private_key().clone(),
        yggdrasil_routing::RouterConfig::default(),
        Arc::new(yggdrasil_routing::DefaultCallbacks),
    );
    assert!(router.become_root());
    let dest = yggdrasil_types::PublicKey::from([0xABu8; 32]);
    router.install_path(dest, vec![7, 8, 9], 42);
    let entries = router.routing_entry_count();
    assert!(entries >= 1);
    server.set_router(Arc::new(RwLock::new(router)));

    let self_body = req(&server, "getSelf", None).await;
    assert_eq!(self_body["routing_entries"], entries);

    let tree = req(&server, "getTree", None).await;
    let tree_arr = tree["tree"].as_array().expect("tree array");
    assert!(!tree_arr.is_empty());
    let hex_key = hex::encode(core.public_key().as_bytes());
    let ours = tree_arr
        .iter()
        .find(|e| e["key"] == hex_key)
        .expect("self in tree");
    assert_eq!(ours["parent"], hex_key);
    assert!(ours["sequence"].as_u64().unwrap() >= 1);
    assert!(ours.get("path").is_none());

    let paths = req(&server, "getPaths", None).await;
    let paths_arr = paths["paths"].as_array().expect("paths array");
    let dest_hex = hex::encode(dest.as_bytes());
    let entry = paths_arr
        .iter()
        .find(|e| e["key"] == dest_hex)
        .expect("installed path");
    assert_eq!(entry["path"], serde_json::json!([7, 8, 9]));
    assert_eq!(entry["sequence"], 42);
}

#[tokio::test]
async fn get_peers_includes_down_persistent_and_rates() {
    let (server, _core) = server_with_core();
    let (links, mut incoming) = Links::new(PrivateKey::generate());
    let links = Arc::new(links);
    links.start().await.unwrap();

    // Fail the handshake on a local endpoint under this test's control.
    let reject = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("tcp://{}", reject.local_addr().unwrap());
    links.spawn_persistent_peer(uri.clone(), String::new());
    let (connection, _) = tokio::time::timeout(Duration::from_secs(5), reject.accept())
        .await
        .expect("dial attempt")
        .unwrap();
    drop(connection);
    drop(reject);
    let mut down = None;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let summaries = links.get_links();
        if let Some(s) = summaries
            .into_iter()
            .find(|s| s.info.uri == uri && !s.alive && s.info.last_error.is_some())
        {
            down = Some(s);
            break;
        }
    }
    let down = down.expect("down persistent peer with last_error");
    server.set_links(Arc::clone(&links));
    let peers = req(&server, "getPeers", None).await;
    let arr = peers["peers"].as_array().unwrap();
    let peer = arr
        .iter()
        .find(|p| p["remote"] == down.info.uri)
        .expect("down peer in getPeers");
    assert_eq!(peer["up"], false);
    assert!(peer["last_error_time"].is_number());
    assert_eq!(peer.as_object().unwrap().len(), 16);
    assert!(
        peer.get("last_error")
            .and_then(|v| v.as_str())
            .map(|s| !s.is_empty())
            .unwrap_or(false),
        "last_error: {peer}"
    );

    // Live link for rate proof.
    let (other, mut other_rx) = Links::new(yggdrasil_types::PrivateKey::generate());
    let other = Arc::new(other);
    other.start().await.unwrap();
    let port = links.listen_uri("tcp://127.0.0.1:0").await.unwrap();
    let connect = format!("tcp://127.0.0.1:{port}");
    other
        .connect_uri(&connect, "", yggdrasil_link::LinkType::Persistent, 0, &[])
        .await
        .expect("connect");
    // Each endpoint publishes independently. The rate tick is on the listener.
    let (accepted, dialed) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(incoming.recv(), other_rx.recv())
    })
    .await
    .expect("both peer events");
    let accepted = accepted.expect("inbound peer");
    let dialed = dialed.expect("outbound peer");
    assert_eq!(&accepted.public_key, other.public_key());
    assert_eq!(&dialed.public_key, links.public_key());
    links.add_test_bytes(12_000, 24_000);
    links.force_tick_rates();
    let peers = req(&server, "getPeers", None).await;
    let live = peers["peers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["up"] == true)
        .expect("live peer");
    assert!(
        live["rate_recvd"].as_u64().unwrap() > 0 || live["rate_sent"].as_u64().unwrap() > 0,
        "rates should change after traffic: {live}"
    );
    assert!(live.get("last_error").is_none());
    assert!(live.get("last_error_time").is_none());
    let fields: std::collections::BTreeSet<_> = live
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        fields,
        std::collections::BTreeSet::from([
            "remote",
            "key",
            "address",
            "port",
            "up",
            "inbound",
            "uptime",
            "latency",
            "bytes_recvd",
            "bytes_sent",
            "rate_recvd",
            "rate_sent",
            "priority",
            "cost",
        ])
    );
    assert_eq!(live["latency"], live["cost"]);
    other.stop();
    links.stop();
}

#[tokio::test]
async fn debug_remote_get_self_peers_tree_use_session_proto() {
    let (server, core) = server_with_core();
    core.set_debug_sources(
        Arc::new(|| serde_json::json!({"key": "local", "routing_entries": "1"})),
        Arc::new(Vec::new),
        Arc::new(Vec::new),
    );
    let remote_key = yggdrasil_types::PrivateKey::generate().public_key();
    let core_cb = Arc::clone(&core);
    core.set_session_send(Arc::new(move |key, payload| {
        assert_eq!(payload[0], crate::proto::SESSION_PROTO);
        assert_eq!(payload[1], crate::proto::PROTO_DEBUG);
        let dtype = payload[2];
        match dtype {
            crate::proto::DEBUG_GET_SELF_REQUEST => {
                let json = serde_json::to_vec(&serde_json::json!({"key": "remote"})).unwrap();
                let mut proto = vec![
                    crate::proto::PROTO_DEBUG,
                    crate::proto::DEBUG_GET_SELF_RESPONSE,
                ];
                proto.extend_from_slice(&json);
                let _ = core_cb.handle_session_proto(&key, &proto);
            }
            crate::proto::DEBUG_GET_PEERS_REQUEST => {
                let mut proto = vec![
                    crate::proto::PROTO_DEBUG,
                    crate::proto::DEBUG_GET_PEERS_RESPONSE,
                ];
                proto.extend_from_slice(key.as_bytes());
                let _ = core_cb.handle_session_proto(&key, &proto);
            }
            crate::proto::DEBUG_GET_TREE_REQUEST => {
                let mut proto = vec![
                    crate::proto::PROTO_DEBUG,
                    crate::proto::DEBUG_GET_TREE_RESPONSE,
                ];
                proto.extend_from_slice(&[0x11u8; 32]);
                let _ = core_cb.handle_session_proto(&key, &proto);
            }
            _ => panic!("unexpected debug type {dtype}"),
        }
    }));
    let hex_key = hex::encode(remote_key.as_bytes());
    let args = Some(serde_json::json!({ "key": hex_key }));
    let self_body = req(&server, "debug_remoteGetSelf", args.clone()).await;
    let ip = yggdrasil_address::addr_for_key(&remote_key)
        .map(|a| a.to_string())
        .unwrap();
    assert_eq!(self_body[ip.as_str()]["key"], "remote");

    let peers_body = req(&server, "debug_remoteGetPeers", args.clone()).await;
    assert!(peers_body[ip.as_str()]["keys"].as_array().unwrap().len() == 1);

    let tree_body = req(&server, "debug_remoteGetTree", args).await;
    assert_eq!(tree_body[ip.as_str()]["keys"][0], hex::encode([0x11u8; 32]));
}

#[tokio::test]
async fn get_nodeinfo_remote_key_times_out() {
    let (server, _core) = server_with_core();
    let remote = hex::encode(PrivateKey::generate().public_key().as_bytes());
    let request = AdminRequest {
        name: "getNodeInfo".to_string(),
        arguments: Some(serde_json::json!({ "key": remote })),
        keepalive: false,
    };
    let started = std::time::Instant::now();
    let response = server.handle_request(&request).await;
    assert_eq!(response.status, "error");
    let err = response.error.unwrap();
    assert!(err.contains("timed out waiting for response"), "{err}");
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_secs(5) && elapsed < Duration::from_secs(8),
        "timeout was {elapsed:?}"
    );
}

#[tokio::test]
async fn get_nodeinfo_remote_roundtrip_via_send_callback() {
    let (server, core) = server_with_core();
    let remote_key = PrivateKey::generate().public_key();
    let core_cb = Arc::clone(&core);
    core.set_session_send(Arc::new(move |key, payload| {
        assert_eq!(
            payload,
            vec![
                crate::proto::SESSION_PROTO,
                crate::proto::PROTO_NODEINFO_REQUEST
            ]
        );
        let json = serde_json::to_vec(&serde_json::json!({"name": "remote"})).unwrap();
        let mut proto = vec![crate::proto::PROTO_NODEINFO_RESPONSE];
        proto.extend_from_slice(&json);
        let _ = core_cb.handle_session_proto(&key, &proto);
    }));
    let request = AdminRequest {
        name: "getNodeInfo".to_string(),
        arguments: Some(serde_json::json!({
            "key": hex::encode(remote_key.as_bytes())
        })),
        keepalive: false,
    };
    let response = server.handle_request(&request).await;
    assert_eq!(response.status, "success", "{:?}", response.error);
    let body = response.response.unwrap();
    let hex_key = hex::encode(remote_key.as_bytes());
    assert_eq!(body[hex_key]["name"], "remote");
}

#[test]
fn debug_omits_secrets_while_the_client_and_server_keep_the_wire_values() {
    use crate::admin::{self, responses::GetPeersResponse};
    use serde_json::{from_value, json, to_value};

    let uri = "socks://login:proxy-secret@127.0.0.1:1080/local.invalid:1?password=peer-secret";
    let outgoing = admin::AdminRequest {
        name: "addPeer".into(),
        arguments: Some(json!({"uri":uri})),
    };
    let received: AdminRequest = from_value(to_value(&outgoing).unwrap()).unwrap();
    let response = AdminResponse::new(
        AdminRequestEcho {
            request: received.name.clone(),
            arguments: received.arguments.clone(),
        },
        Ok(json!({"peers":[{"remote":uri,"up":true}]})),
    );
    let encoded = to_value(&response).unwrap();
    let reply: admin::AdminResponse = from_value(encoded.clone()).unwrap();
    let body: GetPeersResponse = from_value(reply.response.clone().unwrap()).unwrap();
    let debug = format!(
        "{outgoing:?} {received:?} {response:?} {:?} {reply:?} {body:?}",
        response.request
    );
    assert!(debug.contains("addPeer"));
    assert!(!debug.contains("proxy-secret"));
    assert!(!debug.contains("peer-secret"));
    assert_eq!(encoded["request"]["arguments"]["uri"], uri);
    assert_eq!(body.peers[0].uri, uri);
}
