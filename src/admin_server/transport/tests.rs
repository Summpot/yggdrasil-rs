use super::*;
use crate::Core;
use crate::admin::{AdminClient, AdminError};
use tokio::net::TcpStream;

fn server(address: &str) -> Arc<AdminServer> {
    let core = Core::with_private_key(crate::PrivateKey::generate()).unwrap();
    let server = Arc::new(AdminServer::new(address, Arc::new(core)));
    server.setup_handlers();
    server
}

#[tokio::test]
async fn tcp_lines_recover_from_invalid_json_and_honor_keepalive() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (stream, _) = listener.accept().await.unwrap();
    let owner = server("none");
    let task = tokio::spawn(handle_connection(stream, Arc::downgrade(&owner)));
    client
        .write_all(
            concat!(
                "no-json\n",
                "{\"request\":\"MiSsInG\",\"arguments\":null,\"keepalive\":true}\r\n",
                "{\"name\":\"LiSt\"}\n",
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut responses = String::new();
    tokio::time::timeout(
        Duration::from_secs(3),
        client.read_to_string(&mut responses),
    )
    .await
    .unwrap()
    .unwrap();
    task.await.unwrap().unwrap();
    let lines: Vec<serde_json::Value> = responses
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["status"], "error");
    assert_eq!(lines[0]["request"], serde_json::json!({"request":""}));
    assert!(
        lines[0]["error"]
            .as_str()
            .unwrap()
            .starts_with("Failed to parse request: ")
    );
    assert_eq!(
        lines[1],
        serde_json::json!({
            "status":"error", "error":"Unknown action 'MiSsInG', try 'list' for help",
            "request": {"request":"MiSsInG"}
        })
    );
    assert_eq!(lines[2]["status"], "success");
    assert_eq!(lines[2]["request"], serde_json::json!({"request":"LiSt"}));
    assert!(lines[2]["response"]["list"].is_array());
}

#[tokio::test]
async fn read_limit_counts_newline_and_allows_final_unterminated_line() {
    let mut line = String::new();
    for len in [ADMIN_MAX_REQUEST_BYTES, ADMIN_MAX_REQUEST_BYTES + 1] {
        let mut data = vec![b' '; len];
        data[len - 1] = b'\n';
        line.clear();
        let result = read_admin_line(&mut data.as_slice(), &mut line).await;
        if len == ADMIN_MAX_REQUEST_BYTES {
            assert_eq!(result.unwrap(), len);
        } else {
            assert!(
                matches!(result, Err(AdminServerError::Io(e)) if e.kind() == std::io::ErrorKind::InvalidData)
            );
        }
    }
    line.clear();
    assert_eq!(
        read_admin_line(&mut &b"{}"[..], &mut line).await.unwrap(),
        2
    );
    assert_eq!(line, "{}");
}

#[tokio::test]
async fn plain_and_prefixed_tcp_clients_exchange_one_line() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = server("none");
    for endpoint in [format!("tcp://{addr}"), addr.to_string()] {
        let client = tokio::task::spawn_blocking(move || {
            AdminClient::new(&endpoint).request("getSelf", None)
        });
        let (stream, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
            .await
            .unwrap()
            .unwrap();
        handle_connection(stream, Arc::downgrade(&server))
            .await
            .unwrap();
        assert_eq!(client.await.unwrap().unwrap().status, "success");
    }
}

#[tokio::test]
async fn disabled_and_repeated_start_stop() {
    for addr in ["", "none"] {
        let server = server(addr);
        server.start().await.unwrap();
        assert!(server.is_running());
        assert!(matches!(
            server.start().await,
            Err(AdminServerError::AlreadyStarted)
        ));
        server.stop().await.unwrap();
        server.stop().await.unwrap();
        assert!(!server.is_running());
    }
}

#[cfg(unix)]
#[tokio::test]
async fn unix_client_and_server_round_trip() {
    let dir = std::env::temp_dir().join(format!("ygg-admin-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("test.sock");
    let endpoint = format!("unix://{}", path.display());
    let other = server(&endpoint);
    let server = server(&endpoint);
    server.start().await.unwrap();
    assert!(matches!(
        other.start().await,
        Err(AdminServerError::Io(e)) if e.kind() == io::ErrorKind::AddrInUse
    ));
    assert!(!other.is_running());
    let response =
        tokio::task::spawn_blocking(move || AdminClient::new(&endpoint).request("missing", None))
            .await
            .unwrap();
    assert!(
        matches!(response, Err(AdminError::AdminSocket(e)) if e == "Unknown action 'missing', try 'list' for help")
    );
    server.stop().await.unwrap();
    other.start().await.unwrap();
    other.stop().await.unwrap();
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[cfg(not(unix))]
#[tokio::test]
async fn unsupported_unix_addresses_keep_distinct_errors() {
    let addr = "unix:///test";
    assert!(
        matches!(server(addr).start().await, Err(AdminServerError::InvalidEndpoint(e)) if e == "Unix sockets not supported on this platform")
    );
    assert!(
        matches!(AdminClient::new(addr).request("list", None), Err(AdminError::InvalidEndpoint(e)) if e == "Unix sockets are not supported on this platform")
    );
}

#[tokio::test]
async fn a_single_oversized_line_has_bounded_cost() {
    let data = vec![b' '; 3 * ADMIN_MAX_REQUEST_BYTES];
    let mut input = data.as_slice();
    let mut line = String::new();
    assert!(matches!(read_admin_line(&mut input, &mut line).await,
        Err(AdminServerError::Io(e)) if e.kind() == io::ErrorKind::InvalidData));
    assert_eq!(data.len() - input.len(), ADMIN_MAX_REQUEST_BYTES + 1);
    assert_eq!(line.len(), ADMIN_MAX_REQUEST_BYTES + 1);
}

#[cfg(unix)]
#[tokio::test]
async fn admin_never_replaces_a_regular_file() {
    let dir = std::env::temp_dir().join(format!("ygg-admin-file-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("config");
    std::fs::write(&path, "keep").unwrap();
    let server = server(&format!("unix://{}", path.display()));
    let result = server.start().await;
    let content = std::fs::read_to_string(&path);
    server.stop().await.unwrap();
    std::fs::remove_file(&path).unwrap();
    std::fs::remove_dir(dir).unwrap();
    assert!(
        matches!(result, Err(AdminServerError::Io(e)) if e.kind() == io::ErrorKind::AlreadyExists)
    );
    assert_eq!(content.unwrap(), "keep");
}

#[tokio::test]
async fn failed_bind_can_retry_without_a_stop() {
    let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = occupied.local_addr().unwrap();
    let server = server(&addr.to_string());
    assert!(matches!(server.start().await, Err(AdminServerError::Io(_))));
    assert!(!server.is_running());
    drop(occupied);
    server.start().await.unwrap();
    assert!(server.is_running());
    server.stop().await.unwrap();
}

#[tokio::test]
async fn stop_releases_the_listener_before_returning() {
    let addr = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let server = server(&addr.to_string());
    for _ in 0..3 {
        server.start().await.unwrap();
        assert!(matches!(
            server.start().await,
            Err(AdminServerError::AlreadyStarted)
        ));
        let (stop, restart) = tokio::join!(biased; server.stop(), server.start());
        stop.unwrap();
        restart.unwrap();
        server.stop().await.unwrap();
        TcpListener::bind(addr)
            .await
            .expect("admin port still in use");
    }
}

#[tokio::test]
async fn a_keepalive_client_cannot_keep_the_server_alive() {
    for explicit_stop in [false, true] {
        let addr = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let server = server(&addr.to_string());
        let owner = Arc::downgrade(&server);
        server.start().await.unwrap();
        let mut client = BufReader::new(TcpStream::connect(addr).await.unwrap());
        client
            .get_mut()
            .write_all(b"{\"request\":\"list\",\"keepalive\":true}\n")
            .await
            .unwrap();
        let mut response = String::new();
        tokio::time::timeout(Duration::from_secs(3), client.read_line(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert!(response.contains("success"));
        if explicit_stop {
            server.stop().await.unwrap();
        } else {
            drop(server);
            assert!(owner.upgrade().is_none());
        }
        response.clear();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), client.read_line(&mut response))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }
}
