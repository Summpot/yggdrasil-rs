//! Check real tracing events from the public session, link and admin paths.
use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use serde_json::json;
use yggdrasil::admin_server::AdminRequest;
use yggdrasil::{AdminServer, Core, PrivateKey};
use yggdrasil_link::{Links, VersionMetadata};
use yggdrasil_session::{HandleResult, SessionManager, WriteResult};

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn trace_keeps_diagnostics_without_credentials_or_traffic_keys() {
    let log = Log::default();
    let sink = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || sink.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let a = PrivateKey::generate();
    let b = PrivateKey::generate();
    let (alice, bob) = (a.public_key(), b.public_key());
    let meta = VersionMetadata::with_key(alice, 1)
        .encode(&a, b"test-password")
        .unwrap();
    assert!(
        VersionMetadata::decode(&mut &meta[..], b"wrong")
            .await
            .is_err()
    );

    let server = AdminServer::new("none", Arc::new(Core::with_private_key(a.clone()).unwrap()));
    server.setup_handlers();
    let (links, _events) = Links::new(a.clone());
    server.set_links(Arc::new(links));
    let uri = "socks://login:proxy-secret@127.0.0.1:1080/localhost:1?password=peer-secret";
    let response = server
        .handle_request(&AdminRequest {
            name: "addPeer".into(),
            arguments: Some(json!({"uri": uri})),
            keepalive: false,
        })
        .await;
    assert_eq!(response.status, "success");
    assert_eq!(response.request.arguments.unwrap()["uri"], uri);

    let sender = SessionManager::with_group_password(a, "session-secret");
    let receiver = SessionManager::with_group_password(b, "session-secret");
    let plaintext = b"test-message";
    let WriteResult::NeedInit { init, .. } = sender.write_to(bob, plaintext.to_vec()) else {
        panic!("expected init")
    };
    let data = sender.encrypt_init(&bob, &init).unwrap();
    let HandleResult::SendAck { ack, .. } = receiver.handle_data(&alice, &data) else {
        panic!("expected ack")
    };
    let data = receiver.encrypt_ack(&alice, &ack).unwrap();
    let HandleResult::SendBuffered { data, .. } = sender.handle_data(&bob, &data) else {
        panic!("expected buffered message")
    };
    let WriteResult::Send { data } = sender.write_to(bob, data) else {
        panic!("expected ciphertext")
    };
    let HandleResult::Received { payload } = receiver.handle_data(&alice, &data) else {
        panic!("expected plaintext")
    };
    assert_eq!(payload, plaintext);

    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    assert!(text.contains("Adding peer"));
    assert!(text.contains("Shared secrets established"));
    assert!(text.contains("Signature verification failed"));
    for field in [
        "recv_shared=",
        "send_shared=",
        "hash_hex=",
        "data_hex=",
        "payload_hex=",
        "proxy-secret",
        "peer-secret",
        "session-secret",
        "test-message",
    ] {
        assert!(!text.contains(field), "unexpected sensitive field {field}");
    }
    let session = sender.get_session(&bob).unwrap();
    let state = session.read();
    assert!(!text.contains(&hex::encode(state.send_shared.as_bytes())));
    assert!(!text.contains(&hex::encode(meta)));
    assert!(!text.contains(&hex::encode(plaintext)));
}
