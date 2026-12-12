//! Drive the binary against a disposable, local JSON lines responder.
use std::{process::Output, time::Duration};

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;

async fn invoke(args: &[&str], expected: Value, response: Value) -> Output {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("tcp://{}", listener.local_addr().unwrap());
    let mut child = Command::new(env!("CARGO_BIN_EXE_yggdrasil"));
    child
        .args(["--endpoint", &endpoint])
        .args(args)
        .env_remove("RUST_LOG")
        .kill_on_drop(true);
    let serve = async {
        let (stream, _) = listener.accept().await.unwrap();
        let mut conn = BufReader::new(stream);
        let mut line = String::new();
        conn.read_line(&mut line).await.unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&line).unwrap(),
            expected,
            "{args:?}"
        );
        conn.get_mut()
            .write_all(format!("{response}\n").as_bytes())
            .await
            .unwrap();
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        let output = child.output();
        tokio::pin!(output);
        tokio::select! {
            () = serve => output.await.unwrap(),
            result = &mut output => {
                let output = result.unwrap();
                panic!(
                    "{args:?} exited before the response ({}): {}",
                    output.status,
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out for {args:?}"))
}

async fn success(args: &[&str], expected: Value, body: Value) -> String {
    let output = invoke(args, expected, json!({"status":"success", "response":body})).await;
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[tokio::test]
async fn json_mode_passes_unknown_fields_through_and_uses_original_names() {
    for (args, request) in [
        (vec!["list", "--json"], json!({"name":"list"})),
        (vec!["getself", "-j"], json!({"name":"getSelf"})),
        (
            vec!["getpeers", "--sort", "cost", "--json"],
            json!({"name":"getPeers","arguments":{"sort":"cost"}}),
        ),
        (
            vec!["get-node-info", "abc", "-j"],
            json!({"name":"getNodeInfo","arguments":{"key":"abc"}}),
        ),
        (vec!["gettree", "-j"], json!({"name":"getTree"})),
        (vec!["get-paths", "-j"], json!({"name":"getPaths"})),
        (vec!["getsessions", "-j"], json!({"name":"getSessions"})),
        (vec!["get-tun", "-j"], json!({"name":"getTUN"})),
        (
            vec!["raw", "FreeForm", "k=1", "ignored", "k=2=3"],
            json!({"name":"FreeForm","arguments":{"k":"2=3"}}),
        ),
    ] {
        assert_eq!(
            success(&args, request, json!({"extra":42})).await,
            "{\n  \"extra\": 42\n}\n"
        );
    }
}

#[tokio::test]
async fn human_readable_outputs_and_peer_arguments() {
    let table = success(
        &["get-peers"],
        json!({"name":"getPeers"}),
        json!({
            "peers":[{"up":true,"latency":12450,"remote":"tcp://example","address":"200::1"}]
        }),
    )
    .await;
    for label in ["URI", "Up", "Out", "tcp://example", "200::1", "12.45ms"] {
        assert!(table.contains(label), "{table}");
    }
    assert_eq!(
        success(
            &["getnodeinfo"],
            json!({"name":"getNodeInfo"}),
            json!({"self":"legacy"})
        )
        .await,
        "\"legacy\"\n"
    );
    assert_eq!(
        success(
            &["addpeer", "tcp://example", "-i", "eth0"],
            json!({"name":"addPeer","arguments":{"uri":"tcp://example","interface":"eth0"}}),
            json!({})
        )
        .await,
        "Peer added successfully\n"
    );
    assert_eq!(
        success(
            &["remove-peer", "tcp://example"],
            json!({"name":"removePeer","arguments":{"uri":"tcp://example"}}),
            json!({})
        )
        .await,
        "Peer removed successfully\n"
    );
    let error = invoke(
        &["raw", "unknown"],
        json!({"name":"unknown"}),
        json!({"status":"error","error":"missing"}),
    )
    .await;
    assert!(!error.status.success());
    assert_eq!(error.stderr, b"Error: admin socket error: missing\n");
}
