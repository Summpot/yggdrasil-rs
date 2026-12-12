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
mod interface;
pub use interface::{apply_source_interface, source_interface_bind_needed};
mod retry;
mod server;
mod snapshot;
mod uri;
pub use crate::metrics::LinkMetrics;
pub use server::LinksListenerFactory;
pub use snapshot::LinkSummary;
use uri::PeerUri;
pub use uri::{LinkUriOptions, MINIMUM_BACKOFF, parse_link_uri_options};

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
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn test_links_creation() {
        // Install the ring crypto provider for rustls (required for tests)
        let _ = rustls::crypto::ring::default_provider().install_default();

        let private_key = PrivateKey::generate();
        let (links, _rx) = Links::new(private_key);

        assert!(!links.is_running());

        links.start().await.unwrap();
        assert!(links.is_running());

        links.stop();
        assert!(!links.is_running());
    }

    #[tokio::test]
    async fn test_empty_uri_is_rejected() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let private_key = PrivateKey::generate();
        let (links, _rx) = Links::new(private_key);
        let links = Arc::new(links);

        let err = links
            .connect_uri("", "", LinkType::Persistent, 0, &[])
            .await
            .unwrap_err();
        assert!(matches!(err, LinkError::EmptyUri));

        let err = links.listen_uri("").await.unwrap_err();
        assert!(matches!(err, LinkError::EmptyUri));
    }

    async fn started_pair() -> (
        Arc<Links>,
        Arc<Links>,
        mpsc::UnboundedReceiver<PeerConnectedEvent>,
        mpsc::UnboundedReceiver<PeerConnectedEvent>,
    ) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (a, rx_a) = Links::new(PrivateKey::generate());
        let (b, rx_b) = Links::new(PrivateKey::generate());
        let a = Arc::new(a);
        let b = Arc::new(b);
        a.start().await.unwrap();
        b.start().await.unwrap();
        (a, b, rx_a, rx_b)
    }

    async fn assert_loopback_scheme(scheme: &str) {
        let (a, b, mut rx_a, mut rx_b) = started_pair().await;
        let listen = format!("{scheme}://127.0.0.1:0");
        let port = a.listen_uri(&listen).await.expect("listen");
        let connect = format!("{scheme}://127.0.0.1:{port}");
        let key = b
            .connect_uri(&connect, "", LinkType::Persistent, 0, &[])
            .await
            .expect("connect");
        assert_eq!(&key, a.public_key());
        tokio::time::timeout(Duration::from_secs(5), rx_a.recv())
            .await
            .expect("inbound event")
            .expect("inbound peer");
        tokio::time::timeout(Duration::from_secs(5), rx_b.recv())
            .await
            .expect("outbound event")
            .expect("outbound peer");
        assert!(a.has_active_connection(b.public_key()));
        assert!(b.has_active_connection(a.public_key()));
        a.stop();
        b.stop();
    }

    #[tokio::test]
    async fn tcp_loopback_listen_connect() {
        assert_loopback_scheme("tcp").await;
    }

    #[tokio::test]
    async fn tls_loopback_listen_connect() {
        assert_loopback_scheme("tls").await;
    }

    #[tokio::test]
    async fn ws_loopback_listen_connect() {
        assert_loopback_scheme("ws").await;
    }

    #[tokio::test]
    async fn wss_loopback_listen_connect() {
        assert_loopback_scheme("wss").await;
    }

    #[tokio::test]
    async fn quic_loopback_listen_connect() {
        assert_loopback_scheme("quic").await;
    }

    #[tokio::test]
    async fn socks_listen_is_unsupported() {
        let (a, _b, _rx_a, _rx_b) = started_pair().await;
        let err = a.listen_uri("socks://127.0.0.1:0").await.unwrap_err();
        assert!(
            err.to_string().contains("SOCKS listener not supported"),
            "{err}"
        );
        a.stop();
    }

    async fn run_socks5_stub(listener: TcpListener) {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut hdr = [0u8; 2];
                if client.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; hdr[1] as usize];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if client.write_all(&[0x05, 0x00]).await.is_err() {
                    return;
                }
                let mut req = [0u8; 4];
                if client.read_exact(&mut req).await.is_err() {
                    return;
                }
                let dest = match req[3] {
                    0x01 => {
                        let mut ip = [0u8; 4];
                        if client.read_exact(&mut ip).await.is_err() {
                            return;
                        }
                        std::net::IpAddr::from(ip)
                    }
                    0x04 => {
                        let mut ip = [0u8; 16];
                        if client.read_exact(&mut ip).await.is_err() {
                            return;
                        }
                        std::net::IpAddr::from(ip)
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        if client.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut name = vec![0u8; len[0] as usize];
                        if client.read_exact(&mut name).await.is_err() {
                            return;
                        }
                        let Ok(s) = String::from_utf8(name) else {
                            return;
                        };
                        match tokio::net::lookup_host((s.as_str(), 0)).await {
                            Ok(mut addrs) => match addrs.next() {
                                Some(a) => a.ip(),
                                None => return,
                            },
                            Err(_) => return,
                        }
                    }
                    _ => return,
                };
                let mut portb = [0u8; 2];
                if client.read_exact(&mut portb).await.is_err() {
                    return;
                }
                let port = u16::from_be_bytes(portb);
                let Ok(target) = TcpStream::connect((dest, port)).await else {
                    let _ = client
                        .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return;
                };
                if client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await
                    .is_err()
                {
                    return;
                }
                let (mut cr, mut cw) = client.into_split();
                let (mut tr, mut tw) = target.into_split();
                let _ = tokio::join!(
                    tokio::io::copy(&mut cr, &mut tw),
                    tokio::io::copy(&mut tr, &mut cw)
                );
            });
        }
    }

    #[tokio::test]
    async fn socks_loopback_via_stub() {
        let (a, b, mut rx_a, mut rx_b) = started_pair().await;
        let port = a.listen_uri("tcp://127.0.0.1:0").await.unwrap();
        let stub = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = stub.local_addr().unwrap().port();
        tokio::spawn(run_socks5_stub(stub));
        let uri = format!("socks://127.0.0.1:{proxy_port}/127.0.0.1:{port}");
        let key = b
            .connect_uri(&uri, "", LinkType::Persistent, 0, &[])
            .await
            .expect("socks connect");
        assert_eq!(&key, a.public_key());
        tokio::time::timeout(Duration::from_secs(5), rx_a.recv())
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), rx_b.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(a.has_active_connection(b.public_key()));
        a.stop();
        b.stop();
    }

    #[tokio::test]
    async fn sockstls_loopback_via_stub() {
        let (a, b, mut rx_a, mut rx_b) = started_pair().await;
        let port = a.listen_uri("tls://127.0.0.1:0").await.unwrap();
        let stub = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = stub.local_addr().unwrap().port();
        tokio::spawn(run_socks5_stub(stub));
        let uri = format!("sockstls://127.0.0.1:{proxy_port}/127.0.0.1:{port}");
        let key = b
            .connect_uri(&uri, "", LinkType::Persistent, 0, &[])
            .await
            .expect("sockstls connect");
        assert_eq!(&key, a.public_key());
        tokio::time::timeout(Duration::from_secs(5), rx_a.recv())
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), rx_b.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(a.has_active_connection(b.public_key()));
        a.stop();
        b.stop();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_loopback_listen_connect() {
        let (a, b, mut rx_a, mut rx_b) = started_pair().await;
        let path = std::env::temp_dir().join(format!(
            "ygg-unix-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let uri = format!("unix://{}", path.display());
        a.listen_uri(&uri).await.expect("unix listen");
        let key = b
            .connect_uri(&uri, "", LinkType::Persistent, 0, &[])
            .await
            .expect("unix connect");
        assert_eq!(&key, a.public_key());
        tokio::time::timeout(Duration::from_secs(5), rx_a.recv())
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), rx_b.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(a.has_active_connection(b.public_key()));
        a.stop();
        b.stop();
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn pinned_key_match_succeeds_mismatch_fails() {
        let (a, b, mut rx_a, mut rx_b) = started_pair().await;
        let port = a.listen_uri("tcp://127.0.0.1:0").await.unwrap();
        let good = format!(
            "tcp://127.0.0.1:{port}?key={}",
            hex::encode(a.public_key().as_bytes())
        );
        let key = b
            .connect_uri(&good, "", LinkType::Persistent, 0, &[])
            .await
            .expect("matching pin");
        assert_eq!(&key, a.public_key());
        let _ = tokio::time::timeout(Duration::from_secs(5), rx_a.recv())
            .await
            .expect("inbound");
        let _ = tokio::time::timeout(Duration::from_secs(5), rx_b.recv())
            .await
            .expect("outbound");
        a.stop();
        b.stop();

        let (a, b, _rx_a, _rx_b) = started_pair().await;
        let port = a.listen_uri("tcp://127.0.0.1:0").await.unwrap();
        let wrong = PrivateKey::generate().public_key();
        let bad = format!(
            "tcp://127.0.0.1:{port}?key={}",
            hex::encode(wrong.as_bytes())
        );
        let err = b
            .connect_uri(&bad, "", LinkType::Persistent, 0, &[])
            .await
            .unwrap_err();
        assert!(
            matches!(err, LinkError::PinnedKey),
            "expected pinned-key error after handshake, got {err}"
        );
        a.stop();
        b.stop();
    }

    #[tokio::test]
    async fn stop_listener_rejects_new_connects() {
        let (a, b, _rx_a, _rx_b) = started_pair().await;
        let listen = "tcp://127.0.0.1:0";
        let port = a.listen_uri(listen).await.unwrap();
        assert!(
            a.stop_listener(listen),
            "stop_listener should match listen URI"
        );
        let connect = format!("tcp://127.0.0.1:{port}");
        let err = b
            .connect_uri(&connect, "", LinkType::Persistent, 0, &[])
            .await
            .unwrap_err();
        assert!(
            !matches!(err, LinkError::PinnedKey),
            "connect after stop_listener must fail: {err}"
        );
        a.stop();
        b.stop();
    }

    async fn http_get(addr: &str, path: &str) -> (u16, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf);
        let status = text
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        (status, text.into_owned())
    }

    #[tokio::test]
    async fn ws_listener_answers_health_and_healthz() {
        let (a, _b, _rx_a, _rx_b) = started_pair().await;
        let port = a.listen_uri("ws://127.0.0.1:0").await.unwrap();
        let addr = format!("127.0.0.1:{port}");
        let (status, body) = http_get(&addr, "/health").await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("OK"), "{body}");
        let (status, body) = http_get(&addr, "/healthz").await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("OK"), "{body}");
        a.stop();
    }
}
