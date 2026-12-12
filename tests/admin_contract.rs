use serde_json::{Value, json};
use std::sync::Arc;
use yggdrasil::admin_server::{AdminRequest, AdminServer};
use yggdrasil::{Core, PrivateKey};

fn new() -> (AdminServer, String) {
    let core = Arc::new(Core::with_private_key(PrivateKey::generate()).unwrap());
    let key = hex::encode(core.public_key().as_bytes());
    (AdminServer::new("none", core), key)
}

async fn call(server: &AdminServer, name: &str, arguments: Option<Value>) -> Value {
    serde_json::to_value(
        server
            .handle_request(&AdminRequest {
                name: name.into(),
                arguments,
                keepalive: false,
            })
            .await,
    )
    .unwrap()
}

#[tokio::test]
async fn builtins_work_before_registration_and_keep_dispatch_precedence() {
    let (server, key) = new();
    assert_eq!(
        call(&server, "LIST", Some(Value::Null)).await,
        json!({"request":{"request":"LIST"},"response":{"list":[]},"status":"success"})
    );
    assert!(
        call(&server, "getnodeinfo", None).await["response"]
            .get(&key)
            .is_some()
    );
    server.add_handler("GeTNoDeINFO", "custom", vec!["foo"], |_, _| {
        Err("override".into())
    });
    server.add_handler("LIST", "commands", vec![], |_, _| Err("override".into()));
    assert_eq!(
        call(
            &server,
            "getNodeInfo",
            Some(json!({"key":key.to_uppercase()}))
        )
        .await,
        json!({"request":{"request":"getNodeInfo","arguments":{"key":key.to_uppercase()}},"status":"success","response":{(key):{}}})
    );
    assert_eq!(
        call(&server, "list", None).await["response"]["list"],
        json!([
            {"command":"getnodeinfo","description":"custom","fields":["foo"]},
            {"command":"list","description":"commands","fields":[]}
        ])
    );
}

#[tokio::test]
async fn catalog_matches_published_names_and_fields() {
    let (server, _) = new();
    server.setup_handlers();
    server.setup_handlers();
    let commands = server.get_handler_list();
    let names: Vec<_> = commands.iter().map(|(name, _, _)| name.as_str()).collect();
    assert_eq!(
        names,
        [
            "addpeer",
            "debug_remotegetpeers",
            "debug_remotegetself",
            "debug_remotegettree",
            "getmulticastinterfaces",
            "getnodeinfo",
            "getpaths",
            "getpeers",
            "getself",
            "getsessions",
            "gettree",
            "gettun",
            "list",
            "removepeer"
        ]
    );
    let list = call(&server, "list", None).await;
    let items = list["response"]["list"].as_array().unwrap();
    assert_eq!(items.len(), commands.len());
    for (item, (name, desc, fields)) in items.iter().zip(commands) {
        let expected: &[&str] = match name.as_str() {
            "addpeer" | "removepeer" => &["uri", "interface"],
            "getpeers" => &["sort"],
            "getnodeinfo"
            | "debug_remotegetpeers"
            | "debug_remotegetself"
            | "debug_remotegettree" => &["key"],
            _ => &[],
        };
        assert_eq!(fields, expected, "{name}");
        assert_eq!(
            item,
            &json!({"command":name,"description":desc,"fields":fields})
        );
    }
    server.add_handler("GETSELF", "updated", vec![], |args, _| {
        Ok(json!({"custom":args}))
    });
    assert_eq!(
        call(&server, "getSelf", Some(json!(7))).await["response"],
        json!({"custom":7})
    );
}

#[tokio::test]
async fn reserved_commands_preserve_key_errors_and_request_echo() {
    let (server, _) = new();
    for name in [
        "getNodeInfo",
        "debug_remoteGetSelf",
        "debug_remoteGetTree",
        "debug_remoteGetPeers",
    ] {
        server.add_handler(name, "shadowed", vec![], |_, _| Ok(json!("override")));
        for (key, expected) in [
            ("ff", "invalid public key length"),
            (
                "z0",
                "failed to decode public key: Invalid character 'z' at position 0",
            ),
        ] {
            let args = json!({"key":key});
            assert_eq!(
                call(&server, name, Some(args.clone())).await,
                json!({"request":{"request":name,"arguments":args},"status":"error","error":expected})
            );
        }
        if name != "getNodeInfo" {
            assert_eq!(
                call(&server, name, None).await["error"],
                "invalid public key length"
            );
        }
    }
}

#[tokio::test]
async fn peers_require_the_existing_arguments_and_link_manager() {
    let (server, _) = new();
    server.setup_handlers();
    for name in ["addPeer", "removePeer"] {
        assert_eq!(call(&server, name, None).await["error"], "uri required");
        assert_eq!(
            call(&server, name, Some(json!({"uri":"tcp://localhost:1"}))).await["error"],
            "links manager not initialised"
        );
    }
    assert_eq!(
        call(&server, "addPeer", Some(json!({"uri":"  "}))).await["error"],
        "uri required"
    );
    assert_eq!(
        call(&server, "removePeer", Some(json!({"uri":"  "}))).await["error"],
        "links manager not initialised"
    );
}

#[tokio::test]
async fn successful_remove_peer_retires_the_retry_task_too() {
    use std::time::Duration;
    use tokio::{net::TcpListener, time::timeout};
    use yggdrasil_link::{Links, perform_handshake};

    let (server, _) = new();
    server.setup_handlers();
    let (links, mut events) = Links::new(PrivateKey::generate());
    let links = Arc::new(links);
    links.start().await.unwrap();
    server.set_links(Arc::clone(&links));
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("tcp://{}", tcp.local_addr().unwrap());
    let args = Some(json!({"uri":uri}));
    assert_eq!(
        call(&server, "addPeer", args.clone()).await["status"],
        "success"
    );
    let (mut remote, _) = timeout(Duration::from_secs(3), tcp.accept())
        .await
        .unwrap()
        .unwrap();
    // Until an active connection is present the existing command reports not found.
    assert_eq!(
        call(&server, "removePeer", args.clone()).await["error"],
        "peer not found"
    );
    let key = PrivateKey::generate();
    let _event = timeout(Duration::from_secs(5), async {
        perform_handshake(&mut remote, &key, 0, &[]).await.unwrap();
        events.recv().await.unwrap()
    })
    .await
    .unwrap();
    assert_eq!(
        call(&server, "removePeer", args.clone()).await["status"],
        "success"
    );
    assert_eq!(
        call(&server, "removePeer", args).await["error"],
        "peer not found"
    );
    assert!(
        timeout(Duration::from_millis(1500), tcp.accept())
            .await
            .is_err(),
        "removed peer retried"
    );
    assert_eq!(
        call(&server, "getPeers", None).await["response"]["peers"],
        json!([])
    );
    links.stop();
}
