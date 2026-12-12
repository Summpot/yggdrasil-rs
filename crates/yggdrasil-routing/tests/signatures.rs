use std::sync::Arc;
use yggdrasil_routing::{DefaultCallbacks, Router, RouterConfig};
use yggdrasil_types::PrivateKey;
use yggdrasil_wire::RouterSigReq;

// This exported method historically used local-first signing. The daemon
// replies through PeerHandler, whose requester-first order is tested there.
#[test]
fn legacy_router_method_preserves_local_first_signature() {
    let key = PrivateKey::generate();
    let local = key.public_key();
    let remote = PrivateKey::generate().public_key();
    let mut router = Router::new(key, RouterConfig::default(), Arc::new(DefaultCallbacks));
    router.add_peer_with_port(remote, 37, 0);
    let response = router.handle_sig_request(&remote, &RouterSigReq::new(5, 9));
    assert_eq!(response.port, 37);
    assert!(local.verify(&response.bytes_for_sig(&local, &remote), &response.psig));
}
