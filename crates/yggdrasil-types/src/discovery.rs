//! Shared discovery contracts. Peering can consume advertisements without
//! linking the multicast implementation or enumerating host interfaces.

use std::net::{SocketAddr, SocketAddrV6};

use async_trait::async_trait;

use crate::PublicKey;

/// Trait for creating TLS listeners.
/// This allows the multicast module to create listeners without depending on yggdrasil-link.
#[async_trait]
pub trait ListenerFactory: Send + Sync {
    /// Create a TLS listener on the given address.
    /// Returns the actual port that was bound (may differ if port was 0).
    async fn listen(
        &self,
        addr: SocketAddrV6,
        interface: &str,
        password: &[u8],
        priority: u8,
    ) -> Result<u16, Box<dyn std::error::Error + Send + Sync>>;

    /// Stop the listener on the given interface.
    async fn stop_listener(&self, interface: &str);
}

/// Event emitted when a peer is discovered via multicast.
#[derive(Clone)]
pub struct PeerDiscoveredEvent {
    /// The discovered peer's public key.
    pub public_key: PublicKey,
    /// The address to connect to.
    pub addr: SocketAddr,
    /// The interface on which the peer was discovered.
    pub interface: String,
    /// Priority of the interface.
    pub priority: u8,
    /// Password for the connection (if any).
    pub password: String,
}

impl std::fmt::Debug for PeerDiscoveredEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerDiscoveredEvent")
            .field("public_key", &self.public_key)
            .field("addr", &self.addr)
            .field("interface", &self.interface)
            .field("priority", &self.priority)
            .finish_non_exhaustive()
    }
}
