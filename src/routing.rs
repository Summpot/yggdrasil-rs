use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use parking_lot::RwLock;
use tracing::{trace, warn};
use yggdrasil::Core;
use yggdrasil::icmpv6;
use yggdrasil::proto::wrap_session_traffic;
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
    /// Session/TUN MTU used for ICMPv6 Packet Too Big (Go `ipv6rwc` MTU).
    session_mtu: AtomicU32,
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
            session_mtu: AtomicU32::new(65535),
        }
    }

    /// Session payload MTU advertised in ICMPv6 Packet Too Big.
    pub fn set_session_mtu(&self, mtu: u32) {
        self.session_mtu.store(mtu.max(1280), Ordering::Relaxed);
    }

    pub fn session_mtu(&self) -> u32 {
        self.session_mtu.load(Ordering::Relaxed)
    }

    pub fn core(&self) -> &Arc<Core> {
        &self.core
    }

    /// Handle IPv6 packet read from TUN.
    ///
    /// Returns an ICMPv6 Packet Too Big to write back to TUN when the packet
    /// exceeds the session MTU.
    pub fn handle_outgoing_ipv6_packet(&self, packet: &[u8]) -> Option<Vec<u8>> {
        if let Some(ptb) = icmpv6::maybe_packet_too_big(packet, self.session_mtu()) {
            return Some(ptb);
        }

        let dst_bytes: [u8; 16] = packet[24..40]
            .try_into()
            .expect("IPv6 destination address slice is exactly 16 bytes");
        let dest_addr: std::net::Ipv6Addr = dst_bytes.into();

        // Only handle Yggdrasil range
        if dst_bytes[0] != 0x02 && dst_bytes[0] != 0x03 {
            trace!(dst = %dest_addr, "Destination not in Yggdrasil range, ignoring");
            return None;
        }

        let dest_ygg_addr = yggdrasil_address::Address::from_bytes(dst_bytes);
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
                return None;
            }
        };

        self.send_session_payload(dest_key, wrap_session_traffic(packet));
        None
    }

    /// Shared router lock for admin snapshots.
    pub fn router(&self) -> Arc<RwLock<Router>> {
        Arc::clone(&self.router)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use yggdrasil_types::PrivateKey;

    fn sample_ipv6(len: usize) -> Vec<u8> {
        let mut p = vec![0u8; len];
        p[0] = 0x60;
        let payload = (len.saturating_sub(40) as u16).to_be_bytes();
        p[4..6].copy_from_slice(&payload);
        p[7] = 64;
        p[24] = 0x02;
        p[39] = 1;
        p
    }

    #[test]
    fn oversized_tun_packet_produces_icmpv6_type_2() {
        let core = Arc::new(Core::with_private_key(PrivateKey::generate()).unwrap());
        let routing = RoutingRuntime::new(core);
        routing.set_session_mtu(1280);
        let packet = sample_ipv6(2000);
        let ptb = routing
            .handle_outgoing_ipv6_packet(&packet)
            .expect("packet too big");
        assert_eq!(ptb[0] >> 4, 6);
        assert_eq!(ptb[6], 58);
        assert_eq!(ptb[40], 2);
        assert_eq!(&ptb[44..48], &1280u32.to_be_bytes());
        assert!(
            routing
                .handle_outgoing_ipv6_packet(&sample_ipv6(40))
                .is_none()
        );
    }
}
