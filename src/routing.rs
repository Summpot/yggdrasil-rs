use std::sync::Arc;

use parking_lot::RwLock;
use tracing::{trace, warn};
use yggdrasil::proto::wrap_session_traffic;
use yggdrasil::{Core, Ipv6Packet};
use yggdrasil_routing::{Router, RouterCallbacks, RouterConfig};
use yggdrasil_types::PublicKey;

mod control;
mod delivery;
#[cfg(test)]
mod flow_tests;
mod paths;
mod session;

/// Router callbacks used by the main crate to configure bloom transforms.
struct RoutingCallbacks;

impl RouterCallbacks for RoutingCallbacks {
    fn bloom_transform(&self, key: &PublicKey) -> PublicKey {
        // Match the Go implementation by using the /64 subnet-derived key so
        // that lookups can operate on partial keys reconstructed from
        // addresses.
        yggdrasil_address::subnet_for_key(key)
            .map(|s| s.get_key())
            .unwrap_or(*key)
    }

    fn path_notify(&self, _key: &PublicKey) {}
}

/// Routing runtime that drives the router state machine and packet forwarding.
pub struct RoutingRuntime {
    core: Arc<Core>,
    router: Arc<RwLock<Router>>,
    peers: RwLock<control::Peers>,
}

impl RoutingRuntime {
    pub fn new(core: Arc<Core>) -> Self {
        let callbacks = Arc::new(RoutingCallbacks);
        let mut router = Router::new(
            core.private_key().clone(),
            RouterConfig::default(),
            callbacks,
        );
        // Start as root so we always have our own routing info
        let _ = router.become_root();

        Self {
            core,
            router: Arc::new(RwLock::new(router)),
            peers: RwLock::default(),
        }
    }

    pub fn core(&self) -> &Arc<Core> {
        &self.core
    }

    /// Forward an IPv6 packet checked at the TUN boundary.
    pub fn send_ipv6(&self, packet: Ipv6Packet<'_>) {
        let dest_addr = packet.destination();
        let dest_ygg_addr = yggdrasil_address::Address::from_bytes(dest_addr.octets());
        if !dest_ygg_addr.is_in_network() {
            trace!(dst = %dest_addr, "Destination not in Yggdrasil range, ignoring");
            return;
        }

        let dest_key = {
            let router = self.router.read();
            router.key_for_address(&dest_ygg_addr)
        };

        let dest_key = match dest_key {
            Some(key) => key,
            None => {
                // Attempt a key lookup using the partial key derived from the
                // destination address. This mirrors the Go implementation's
                // SendLookup path when we don't yet know the full public key.
                let partial = dest_ygg_addr.get_key();
                warn!(dst = %dest_addr, "No known public key for destination address, initiating lookup");
                self.initiate_path_lookup(partial, None);
                return;
            }
        };

        self.send_session_payload(dest_key, wrap_session_traffic(packet.as_bytes()));
    }

    /// Shared router lock for admin snapshots.
    pub fn router(&self) -> Arc<RwLock<Router>> {
        Arc::clone(&self.router)
    }
}
