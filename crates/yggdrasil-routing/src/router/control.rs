//! A key has one set of control messages shared by all its active ports.
use std::collections::{HashSet, hash_map::Entry};
use std::time::Duration;

use yggdrasil_types::{PeerPort, PublicKey, Signature};
use yggdrasil_wire::{RouterSigReq, RouterSigRes};

use super::Router;
use crate::peer::PeerInfo;

pub(super) struct PeerControl {
    request: RouterSigReq,
    pub(super) response: Option<RouterSigRes>,
    /// Subjects whose newest announcement still needs to be sent.
    pub(super) pending: HashSet<PublicKey>,
}

impl Router {
    /// Add a peer to the router with an explicit port assignment.
    pub fn add_peer_with_port(&mut self, key: PublicKey, port: PeerPort, priority: u8) -> PeerInfo {
        let (info, displaced) = self.peers.insert_connection(key, port, priority);
        if let Some(old) = displaced {
            self.retire_if_disconnected(&old);
        }

        let request = self.new_sig_req();
        match self.controls.entry(key) {
            Entry::Occupied(mut state) => {
                // A second port refreshes the challenge. Keep any confirmed
                // parent response and pending updates for the same peer key.
                state.get_mut().request = request;
            }
            Entry::Vacant(slot) => {
                self.blooms.add_peer(key);
                let pending = self.infos.keys().copied().filter(|k| *k != key).collect();
                slot.insert(PeerControl {
                    request,
                    response: None,
                    pending,
                });
            }
        }

        info
    }

    /// Add a peer to the router, allocating a port automatically.
    pub fn add_peer(&mut self, key: PublicKey, priority: u8) -> PeerInfo {
        let port = self.peers.allocate_port(&key);
        self.add_peer_with_port(key, port, priority)
    }

    /// Remove a peer from the router.
    pub fn remove_peer(&mut self, key: &PublicKey, port: PeerPort) {
        if self.peers.remove_peer(key, port) {
            self.retire_if_disconnected(key);
        }
    }

    fn retire_if_disconnected(&mut self, key: &PublicKey) {
        if self.peers.is_connected(key) {
            return;
        }
        self.controls.remove(key);
        self.blooms.remove_peer(key);
        self.pending_blooms.retain(|(peer, _)| peer != key);
    }

    /// Create a new signature request.
    pub(super) fn new_sig_req(&self) -> RouterSigReq {
        let seq = self
            .infos
            .get(&self.public_key)
            .map(|i| i.sig_res.req.seq + 1)
            .unwrap_or(1);

        // Generate a cryptographically secure random nonce
        use rand::RngCore;
        let mut nonce_bytes = [0u8; 8];
        rand::rng().fill_bytes(&mut nonce_bytes);
        let nonce = u64::from_be_bytes(nonce_bytes);

        RouterSigReq::new(seq, nonce)
    }

    /// Handle a signature request using the legacy local-first field order.
    /// Live peer replies use [`RouterSigRes::signed`] with the requester first.
    pub fn handle_sig_request(&self, peer_key: &PublicKey, req: &RouterSigReq) -> RouterSigRes {
        let port = self
            .peers
            .get_by_key(peer_key)
            .and_then(|peers| peers.values().next())
            .map(|p| p.port)
            .unwrap_or(0);

        let mut res = RouterSigRes {
            req: req.clone(),
            port,
            psig: Signature::default(),
        };

        // Sign the response
        let msg = res.bytes_for_sig(&self.public_key, peer_key);
        res.psig = self.private_key.sign(&msg);

        res
    }

    /// Handle a signature response from a peer.
    pub fn handle_sig_response(&mut self, peer_key: &PublicKey, res: &RouterSigRes, rtt: Duration) {
        let Some(peer) = self.controls.get_mut(peer_key) else {
            return;
        };
        if peer.request != res.req || !res.check(&self.public_key, peer_key) {
            return;
        }
        peer.response = Some(res.clone());
        self.peers.update_latency(peer_key, rtt);
    }

    /// List all pending signature requests (for dispatch to peers).
    pub fn pending_requests(&self) -> Vec<(PublicKey, RouterSigReq)> {
        self.controls
            .iter()
            .map(|(k, peer)| (*k, peer.request.clone()))
            .collect()
    }

    /// Start one fresh challenge round after changing our own tree entry.
    pub(super) fn send_requests(&mut self) {
        let request = self.new_sig_req();
        for peer in self.controls.values_mut() {
            peer.request = request.clone();
            peer.response = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DefaultCallbacks, RouterConfig};
    use std::sync::Arc;
    use yggdrasil_types::PrivateKey;

    #[test]
    fn test_nonce_generation_is_random() {
        let key = PrivateKey::generate();
        let config = RouterConfig::default();
        let callbacks = Arc::new(DefaultCallbacks);

        let router = Router::new(key, config, callbacks);

        // Generate multiple nonces and verify they are different
        let nonce1 = router.new_sig_req().nonce;
        let nonce2 = router.new_sig_req().nonce;
        let nonce3 = router.new_sig_req().nonce;

        // All nonces should be non-zero and different from each other
        assert_ne!(nonce1, 0, "Nonce should not be zero");
        assert_ne!(nonce2, 0, "Nonce should not be zero");
        assert_ne!(nonce3, 0, "Nonce should not be zero");
        assert_ne!(nonce1, nonce2, "Nonces should be different");
        assert_ne!(nonce2, nonce3, "Nonces should be different");
        assert_ne!(nonce1, nonce3, "Nonces should be different");
    }

    #[test]
    fn only_authenticated_responses_for_the_pending_request_update_all_peer_links() {
        let local = PrivateKey::generate();
        let remote = PrivateKey::generate();
        let peer = remote.public_key();
        let mut router = Router::new(local, RouterConfig::default(), Arc::new(DefaultCallbacks));
        let other = PrivateKey::generate().public_key();
        router.add_peer_with_port(other, 3, 0);
        router.add_peer_with_port(peer, 1, 0);
        router.add_peer_with_port(peer, 2, 0);
        let (_, req) = router
            .pending_requests()
            .into_iter()
            .find(|(key, _)| *key == peer)
            .unwrap();
        let rtt = Duration::from_millis(9);

        let wrong_nonce = RouterSigReq::new(req.seq, req.nonce ^ 1);
        let stale = RouterSigRes::signed(wrong_nonce, 4, router.public_key(), &remote);
        let forged =
            RouterSigRes::signed(req.clone(), 4, router.public_key(), &PrivateKey::generate());
        for rejected in [stale, forged] {
            router.handle_sig_response(&peer, &rejected, rtt);
            for port in 1..=3 {
                assert_eq!(
                    router.peers.get_by_port(port).unwrap().latency,
                    crate::UNKNOWN_LATENCY
                );
            }
        }

        let valid = RouterSigRes::signed(req, 4, router.public_key(), &remote);
        router.handle_sig_response(&peer, &valid, rtt);
        for port in 1..=2 {
            assert_eq!(router.peers.get_by_port(port).unwrap().latency, rtt * 2);
        }
        assert_eq!(
            router.peers.get_by_port(3).unwrap().latency,
            crate::UNKNOWN_LATENCY
        );
    }
}
