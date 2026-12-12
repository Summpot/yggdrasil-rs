//! Diagnostics can be emitted by downstream users independently of tracing.
use std::sync::Arc;

use yggdrasil_link::{Links, parse_link_uri_options, parse_socks_uri};
use yggdrasil_types::PrivateKey;

#[tokio::test]
async fn peer_snapshots_and_transport_options_do_not_print_credentials() {
    let uri =
        "socks://local-tester:proxy-secret@127.0.0.1:1080/local.invalid:1?password=peer-secret";
    let options = parse_link_uri_options(uri).unwrap();
    let target = parse_socks_uri(uri).unwrap();
    let (links, _) = Links::new(PrivateKey::generate());
    let links = Arc::new(links);
    // The configured entry is visible immediately. No network I/O is needed.
    links.spawn_persistent_peer(uri.to_string(), String::new());
    let snapshot = links.get_links();
    let text = format!("{target:?} {options:?} {snapshot:?}");
    for secret in ["local-tester", "proxy-secret", "peer-secret"] {
        assert!(!text.contains(secret));
    }
    assert!(!text.contains(&format!("{:?}", options.password)));
    assert!(text.contains("socks://127.0.0.1:1080"));
    assert_eq!(snapshot[0].info.uri, uri);
    assert_eq!(options.password, b"peer-secret");
    assert_eq!(target.auth.unwrap().1, "proxy-secret");
}
