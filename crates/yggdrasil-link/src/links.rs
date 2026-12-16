//! Links manager for managing peer connections.
//!
//! This module handles:
//! - TLS listeners for incoming connections
//! - Outbound connections to discovered peers
//! - Handshake protocol execution
//! - Peer connection lifecycle management

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use parking_lot::RwLock;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use yggdrasil_types::{PeerPort, PrivateKey, PublicKey};

mod admission;
mod dial;
mod incoming;
pub use crate::interface::{apply_source_interface, source_interface_bind_needed};
mod retry;
mod server;
mod snapshot;
mod uri;
pub use crate::metrics::LinkMetrics;
pub use server::LinksListenerFactory;
pub use snapshot::LinkSummary;
use uri::PeerUri;
pub use uri::{
    LinkUriOptions, MINIMUM_BACKOFF, parse_link_uri_options, validate_listen_uri, validate_peer_uri,
};

use crate::LinkError;
use crate::peer_handler::{OutgoingPacket, PeerEvent};

/// Link connection type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkType {
    /// Persistent configured peer.
    Persistent,
    /// Ephemeral multicast-discovered peer.
    Ephemeral,
    /// Incoming connection.
    Incoming,
}

/// Information about an active link.
#[derive(Clone)]
pub struct LinkInfo {
    /// URI of the peer connection.
    pub uri: String,
    /// Remote public key.
    pub remote_key: PublicKey,
    /// Remote IPv6 address derived from public key.
    pub remote_addr_v6: String,
    /// Remote socket address.
    pub remote_addr: SocketAddr,
    /// Local socket address.
    pub local_addr: SocketAddr,
    /// Assigned peer port for this link.
    pub peer_port: PeerPort,
    /// Link type (persistent, ephemeral, incoming).
    pub link_type: LinkType,
    /// Protocol (tcp, tls, quic).
    pub protocol: String,
    /// Whether this is an outbound connection.
    pub outbound: bool,
    /// Connection priority.
    pub priority: u8,
    /// When the connection was established.
    pub established: Instant,
    /// Last error (if any).
    pub last_error: Option<String>,
    /// Time of last error.
    pub last_error_time: Option<Instant>,
}

impl std::fmt::Debug for LinkInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkInfo")
            .field("uri", &crate::link::endpoint_for_log(&self.uri))
            .field("remote_key", &self.remote_key)
            .field("peer_port", &self.peer_port)
            .field("link_type", &self.link_type)
            .field("outbound", &self.outbound)
            .field("priority", &self.priority)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct LinkConnection {
    info: LinkInfo,
    metrics: Arc<LinkMetrics>,
    task: JoinHandle<()>,
}

/// Active link connection state.
struct LinkState {
    link_type: LinkType,
    protocol: String,
    conn: Option<LinkConnection>,
    retries: HashMap<String, retry::Retry>,
    last_error: Option<String>,
    last_error_time: Option<Instant>,
}

impl Drop for LinkConnection {
    fn drop(&mut self) {
        self.metrics.alive.store(false, Ordering::Release);
        self.task.abort();
    }
}

impl LinkState {
    fn new(link_type: LinkType, protocol: &str) -> Self {
        Self {
            link_type,
            protocol: protocol.to_owned(),
            conn: None,
            retries: HashMap::new(),
            last_error: None,
            last_error_time: None,
        }
    }

    fn record_error(&mut self, error: Option<String>) {
        self.last_error = error;
        self.last_error_time = Some(Instant::now());
    }

    fn active_for(&self, key: &PublicKey) -> bool {
        self.conn
            .as_ref()
            .is_some_and(|conn| conn.info.remote_key == *key && conn.metrics.is_alive())
    }
}

/// Callback for handling new peer connections.
pub trait LinksCallbacks: Send + Sync {
    fn on_peer_connected(&self, key: PublicKey, priority: u8);
    fn on_peer_disconnected(&self, key: PublicKey);
}

/// Event emitted when a peer connects.
#[derive(Debug)]
pub struct PeerConnectedEvent {
    pub public_key: PublicKey,
    pub ipv6_addr: String,
    pub remote_addr: SocketAddr,
    pub local_addr: SocketAddr,
    pub priority: u8,
    pub outbound: bool,
    pub peer_port: yggdrasil_types::PeerPort,
    pub outgoing_tx: mpsc::Sender<OutgoingPacket>,
    pub event_rx: mpsc::UnboundedReceiver<PeerEvent>,
}

/// Links manager for all peer connections.
pub struct Links {
    /// Our private key.
    private_key: Arc<PrivateKey>,
    /// Our public key.
    public_key: PublicKey,
    server: RwLock<Option<server::Server>>,
    /// Active links by URI.
    links: RwLock<HashMap<String, LinkState>>,
    /// Channel for peer connection events.
    event_tx: mpsc::UnboundedSender<PeerConnectedEvent>,
    /// Allowed public keys (empty = allow all).
    allowed_keys: RwLock<HashSet<PublicKey>>,
    /// Next peer port to allocate (shared across accept handlers).
    next_peer_port: AtomicU64,
}

impl Links {
    /// Create a new links manager.
    pub fn new(private_key: PrivateKey) -> (Self, mpsc::UnboundedReceiver<PeerConnectedEvent>) {
        let public_key = private_key.public_key();
        let (event_tx, event_rx) = mpsc::unbounded_channel();

        let links = Self {
            private_key: Arc::new(private_key),
            public_key,
            server: RwLock::new(None),
            links: RwLock::new(HashMap::new()),
            event_tx,
            allowed_keys: RwLock::new(HashSet::new()),
            next_peer_port: AtomicU64::new(1), // Port 0 is reserved
        };

        (links, event_rx)
    }

    /// Allocate a new peer port.
    fn allocate_peer_port(&self) -> yggdrasil_types::PeerPort {
        self.next_peer_port.fetch_add(1, Ordering::SeqCst)
    }

    /// Check whether we already have a live connection to the given public key.
    pub fn has_active_connection(&self, key: &PublicKey) -> bool {
        self.links
            .read()
            .values()
            .any(|state| state.active_for(key))
    }

    /// Remove a connection from the internal state and mark it as disconnected.
    /// For ephemeral or incoming links we drop the entire entry so it no longer
    /// appears in peer listings.
    pub fn cleanup_connection(&self, key: &PublicKey, peer_port: PeerPort, error: Option<String>) {
        self.links.write().retain(|_, state| {
            let matches = state
                .conn
                .as_ref()
                .is_some_and(|c| c.info.remote_key == *key && c.info.peer_port == peer_port);
            if !matches {
                return true;
            }
            state.conn.take();
            state.record_error(error.clone());
            state.link_type == LinkType::Persistent || !state.retries.is_empty()
        });
    }

    /// Get our public key.
    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// Set allowed public keys (empty = allow all).
    pub fn set_allowed_keys(&self, keys: Vec<PublicKey>) {
        *self.allowed_keys.write() = keys.into_iter().collect();
    }

    /// Disconnect an active stream. A configured peer can reconnect.
    pub fn disconnect(&self, uri: &str) -> Result<bool, LinkError> {
        let mut links = self.links.write();
        let Some(state) = links.get_mut(uri) else {
            return Ok(false);
        };
        let disconnected = state.conn.take().is_some();
        if state.link_type != LinkType::Persistent && state.retries.is_empty() {
            links.remove(uri);
        }
        Ok(disconnected)
    }
}

#[cfg(unix)]
fn unix_placeholder_addr() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 0))
}

#[cfg(test)]
mod tests;
