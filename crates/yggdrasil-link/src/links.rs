//! Links manager for managing peer connections.
//!
//! This module handles:
//! - TLS listeners for incoming connections
//! - Outbound connections to discovered peers
//! - Handshake protocol execution
//! - Peer connection lifecycle management

use std::collections::HashMap;
use std::net::{SocketAddr, SocketAddrV6, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use parking_lot::RwLock;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, trace, warn};
use yggdrasil_types::{PeerPort, PrivateKey, PublicKey};

use crate::LinkError;
use crate::link::endpoint_for_log;
use crate::handshake::perform_handshake;
use crate::peer_handler::{OutgoingPacket, PeerEvent, PeerHandler, create_peer_channels};
use crate::quic::{create_client_endpoint, create_server_endpoint};
use crate::socks::{parse_socks_uri, socks5_dial};
use crate::stream::QuicBiStream;
use crate::tls::{create_insecure_client_config, create_server_config};
use crate::websocket::{accept_ygg_websocket_or_health, connect_ygg_websocket};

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
#[derive(Debug, Clone)]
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

/// Metrics for a live link connection.
#[derive(Debug)]
pub struct LinkMetrics {
    /// Bytes received.
    pub rx: AtomicU64,
    /// Bytes transmitted.
    pub tx: AtomicU64,
    /// Receive rate in bytes/sec (updated on the 1s tick).
    pub rx_rate: AtomicU64,
    /// Transmit rate in bytes/sec (updated on the 1s tick).
    pub tx_rate: AtomicU64,
    last_rx: AtomicU64,
    last_tx: AtomicU64,
    last_tick: parking_lot::Mutex<Instant>,
    /// Whether the connection is still alive.
    pub alive: AtomicBool,
    /// Last measured RTT in microseconds.
    pub rtt_us: AtomicU64,
}

impl LinkMetrics {
    fn new() -> Self {
        Self {
            rx: AtomicU64::new(0),
            tx: AtomicU64::new(0),
            rx_rate: AtomicU64::new(0),
            tx_rate: AtomicU64::new(0),
            last_rx: AtomicU64::new(0),
            last_tx: AtomicU64::new(0),
            last_tick: parking_lot::Mutex::new(Instant::now()),
            alive: AtomicBool::new(true),
            rtt_us: AtomicU64::new(0),
        }
    }

    /// Recompute RX/TX rates from the byte counters if `min_elapsed` has passed.
    pub fn tick_rates(&self, min_elapsed: Duration) {
        let mut last = self.last_tick.lock();
        let elapsed = last.elapsed();
        if elapsed < min_elapsed {
            return;
        }
        let secs = elapsed.as_secs_f64().max(0.001);
        let rx = self.rx.load(Ordering::Relaxed);
        let tx = self.tx.load(Ordering::Relaxed);
        let prev_rx = self.last_rx.swap(rx, Ordering::Relaxed);
        let prev_tx = self.last_tx.swap(tx, Ordering::Relaxed);
        self.rx_rate.store(
            ((rx.saturating_sub(prev_rx) as f64) / secs) as u64,
            Ordering::Relaxed,
        );
        self.tx_rate.store(
            ((tx.saturating_sub(prev_tx) as f64) / secs) as u64,
            Ordering::Relaxed,
        );
        *last = Instant::now();
    }
}

#[derive(Debug)]
struct LinkConnection {
    info: LinkInfo,
    metrics: Arc<LinkMetrics>,
    task: JoinHandle<()>,
}

/// Snapshot of a connection and its counters.
#[derive(Debug, Clone)]
pub struct LinkSummary {
    pub info: LinkInfo,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_rate: u64,
    pub tx_rate: u64,
    pub alive: bool,
    pub rtt_us: u64,
}

/// Active link connection state.
#[allow(dead_code)]
struct LinkState {
    uri: String,
    sintf: String,
    link_type: LinkType,
    protocol: String,
    conn: Option<Arc<LinkConnection>>,
    last_error: Option<String>,
    last_error_time: Option<Instant>,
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
    private_key: PrivateKey,
    /// Our public key.
    public_key: PublicKey,
    /// Running state.
    running: AtomicBool,
    /// Active links by URI.
    links: RwLock<HashMap<String, LinkState>>,
    /// Listener addresses.
    listeners: RwLock<Vec<SocketAddr>>,
    /// Accept-loop tasks keyed by listen URI, bound address, or interface.
    listener_tasks: RwLock<HashMap<String, tokio::task::AbortHandle>>,
    /// TLS configuration for server.
    tls_acceptor: Arc<RwLock<Option<TlsAcceptor>>>,
    /// Self-signed certificate reused by TLS, WSS, and QUIC listeners.
    tls_cert: RwLock<Option<CertificateDer<'static>>>,
    /// PKCS#8 bytes for the TLS private key (`PrivateKeyDer` is not `Clone`).
    tls_key: RwLock<Option<Vec<u8>>>,
    /// Channel for peer connection events.
    event_tx: mpsc::UnboundedSender<PeerConnectedEvent>,
    /// Allowed public keys (empty = allow all).
    allowed_keys: RwLock<HashMap<[u8; 32], ()>>,
    /// Next peer port to allocate (shared across accept handlers).
    next_peer_port: Arc<AtomicU64>,
}

impl Links {
    /// Create a new links manager.
    pub fn new(private_key: PrivateKey) -> (Self, mpsc::UnboundedReceiver<PeerConnectedEvent>) {
        let public_key = private_key.public_key();
        let (event_tx, event_rx) = mpsc::unbounded_channel();

        let links = Self {
            private_key,
            public_key,
            running: AtomicBool::new(false),
            links: RwLock::new(HashMap::new()),
            listeners: RwLock::new(Vec::new()),
            listener_tasks: RwLock::new(HashMap::new()),
            tls_acceptor: Arc::new(RwLock::new(None)),
            tls_cert: RwLock::new(None),
            tls_key: RwLock::new(None),
            event_tx,
            allowed_keys: RwLock::new(HashMap::new()),
            next_peer_port: Arc::new(AtomicU64::new(1)), // Port 0 is reserved
        };

        (links, event_rx)
    }

    /// Allocate a new peer port.
    fn allocate_peer_port(&self) -> yggdrasil_types::PeerPort {
        self.next_peer_port.fetch_add(1, Ordering::SeqCst)
    }

    /// Get a reference to the peer port allocator (for spawned tasks).
    fn peer_port_allocator(&self) -> Arc<AtomicU64> {
        self.next_peer_port.clone()
    }

    /// Check whether we already have a live connection to the given public key.
    pub fn has_active_connection(&self, key: &PublicKey) -> bool {
        let links = self.links.read();
        links.values().any(|state| {
            state.conn.as_ref().map_or(false, |conn| {
                conn.info.remote_key == *key && conn.metrics.alive.load(Ordering::Relaxed)
            })
        })
    }

    /// Remove a connection from the internal state and mark it as disconnected.
    /// For ephemeral or incoming links we drop the entire entry so it no longer
    /// appears in peer listings.
    pub fn cleanup_connection(
        &self,
        key: &PublicKey,
        peer_port: PeerPort,
        error: Option<String>,
    ) {
        let mut links = self.links.write();
        let mut to_remove = Vec::new();

        for (uri, state) in links.iter_mut() {
            let matches_peer = state
                .conn
                .as_ref()
                .map(|conn| conn.info.remote_key == *key && conn.info.peer_port == peer_port)
                .unwrap_or(false);

            if !matches_peer {
                continue;
            }

            if let Some(conn) = state.conn.take() {
                conn.metrics.alive.store(false, Ordering::SeqCst);
                conn.task.abort();
            }

            state.last_error = error.clone();
            state.last_error_time = Some(Instant::now());

            if matches!(state.link_type, LinkType::Ephemeral | LinkType::Incoming) {
                to_remove.push(uri.clone());
            }
        }

        for uri in to_remove {
            links.remove(&uri);
        }
    }

    /// Get our public key.
    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// Set allowed public keys (empty = allow all).
    pub fn set_allowed_keys(&self, keys: Vec<PublicKey>) {
        let mut allowed = self.allowed_keys.write();
        allowed.clear();
        for key in keys {
            allowed.insert(*key.as_bytes(), ());
        }
    }

    /// Check if a public key is allowed.
    fn is_key_allowed(&self, key: &PublicKey) -> bool {
        let allowed = self.allowed_keys.read();
        if allowed.is_empty() {
            return true;
        }
        allowed.contains_key(key.as_bytes())
    }

    /// Start the links manager.
    pub async fn start(&self) -> Result<(), LinkError> {
        if self.running.swap(true, Ordering::SeqCst) {
            return Err(LinkError::Protocol("already started".to_string()));
        }

        let _ = rustls::crypto::ring::default_provider().install_default();

        // Generate self-signed TLS certificate
        let (cert, key) = generate_self_signed_cert(&self.public_key)?;
        let key_bytes = match &key {
            PrivateKeyDer::Pkcs8(pkcs8) => pkcs8.secret_pkcs8_der().to_vec(),
            _ => {
                return Err(LinkError::Tls(
                    "expected PKCS#8 TLS private key".to_string(),
                ));
            }
        };
        *self.tls_cert.write() = Some(cert.clone());
        *self.tls_key.write() = Some(key_bytes);
        let server_config = create_server_config(cert, key)?;
        *self.tls_acceptor.write() = Some(TlsAcceptor::from(server_config));

        info!("Links manager started");
        Ok(())
    }

    fn tls_identity(
        &self,
    ) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), LinkError> {
        let cert = self
            .tls_cert
            .read()
            .clone()
            .ok_or_else(|| LinkError::Protocol("TLS not configured".to_string()))?;
        let key_bytes = self
            .tls_key
            .read()
            .clone()
            .ok_or_else(|| LinkError::Protocol("TLS not configured".to_string()))?;
        Ok((cert, PrivateKeyDer::Pkcs8(key_bytes.into())))
    }

    fn tls_acceptor(&self) -> Result<TlsAcceptor, LinkError> {
        self.tls_acceptor
            .read()
            .clone()
            .ok_or_else(|| LinkError::Protocol("TLS not configured".to_string()))
    }

    /// Stop the links manager.
    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
        let mut tasks = self.listener_tasks.write();
        for (_, handle) in tasks.drain() {
            handle.abort();
        }
        info!("Links manager stopped");
    }

    /// Check if the manager is running.
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// Start a TLS listener on the given address.
    /// Returns the actual port that was bound.
    pub async fn listen(
        self: &Arc<Self>,
        addr: SocketAddr,
        sintf: &str,
        password: &[u8],
    ) -> Result<u16, LinkError> {
        if !self.is_running() {
            return Err(LinkError::Protocol("not started".to_string()));
        }

        let acceptor = {
            let guard = self.tls_acceptor.read();
            guard
                .clone()
                .ok_or_else(|| LinkError::Protocol("TLS not configured".to_string()))?
        };

        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        let actual_port = local_addr.port();

        self.listeners.write().push(local_addr);

        info!(addr = %local_addr, "TLS listener started");

        let private_key = self.private_key.clone();
        let public_key = self.public_key.clone();
        let event_tx = self.event_tx.clone();
        let password = password.to_vec();
        let allowed_keys = self.allowed_keys.read().clone();
        let peer_port_allocator = self.peer_port_allocator();
        let links = Arc::clone(self);

        let handle = tokio::spawn(async move {
            Self::accept_loop(
                links,
                listener,
                acceptor,
                private_key,
                public_key,
                event_tx,
                password,
                allowed_keys,
                peer_port_allocator,
            )
            .await;
        });
        self.register_listener_task(
            &[
                &format!("tls://{local_addr}"),
                sintf,
                &format!("{}", local_addr),
            ],
            &handle,
        );

        Ok(actual_port)
    }

    /// Start a listener from a Listen URI such as `tls://[::]:0?password=secret`.
    /// Password and priority are validated before the socket is opened.
    pub async fn listen_uri(self: &Arc<Self>, uri: &str) -> Result<u16, LinkError> {
        if uri.trim().is_empty() {
            return Err(LinkError::EmptyUri);
        }
        let protocol = uri_scheme(uri);
        let options = parse_link_uri_options(uri)?;
        let port = match protocol.as_str() {
            "tls" => {
                let socket = resolve_uri_socket(uri)?;
                self.listen(socket, "", &options.password).await?
            }
            "tcp" => {
                let socket = resolve_uri_socket(uri)?;
                self.listen_tcp(socket, &options).await?
            }
            "quic" => {
                let socket = resolve_uri_socket(uri)?;
                self.listen_quic(socket, &options).await?
            }
            "ws" => {
                let socket = resolve_uri_socket(uri)?;
                self.listen_ws(socket, false, &options).await?
            }
            "wss" => {
                let socket = resolve_uri_socket(uri)?;
                self.listen_ws(socket, true, &options).await?
            }
            #[cfg(unix)]
            "unix" => self.listen_unix(uri, &options).await?,
            "socks" | "sockstls" => {
                return Err(LinkError::Protocol(
                    "SOCKS listener not supported".to_string(),
                ));
            }
            other => {
                return Err(LinkError::Protocol(format!(
                    "unsupported protocol: {other}"
                )));
            }
        };
        self.alias_listener_key(uri, port, &protocol);
        Ok(port)
    }

    fn alias_listener_key(&self, uri: &str, port: u16, protocol: &str) {
        let addrs: Vec<String> = self
            .listeners
            .read()
            .iter()
            .filter(|a| a.port() == port)
            .map(|a| format!("{protocol}://{a}"))
            .collect();
        let mut tasks = self.listener_tasks.write();
        for bound in addrs {
            if let Some(handle) = tasks.get(&bound).cloned() {
                tasks.insert(uri.to_string(), handle);
                break;
            }
        }
    }

    async fn listen_tcp(
        self: &Arc<Self>,
        addr: SocketAddr,
        options: &LinkUriOptions,
    ) -> Result<u16, LinkError> {
        if !self.is_running() {
            return Err(LinkError::Protocol("not started".to_string()));
        }
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        self.listeners.write().push(local_addr);
        info!(addr = %local_addr, "TCP listener started");

        let links = Arc::clone(self);
        let password = options.password.clone();
        let priority = options.priority;
        let handle = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, remote_addr)) => {
                        let links = Arc::clone(&links);
                        let password = password.clone();
                        tokio::spawn(async move {
                            if let Err(e) = links
                                .adopt_tcp_stream(
                                    stream,
                                    remote_addr,
                                    "tcp",
                                    LinkType::Incoming,
                                    priority,
                                    &password,
                                    false,
                                )
                                .await
                            {
                                debug!(addr = %remote_addr, error = %e, "Incoming TCP connection failed");
                            }
                        });
                    }
                    Err(e) => {
                        warn!(error = %e, "TCP accept error");
                        break;
                    }
                }
            }
        });
        self.register_listener_task(
            &[&format!("tcp://{local_addr}"), &format!("{local_addr}")],
            &handle,
        );
        Ok(local_addr.port())
    }

    async fn listen_ws(
        self: &Arc<Self>,
        addr: SocketAddr,
        secure: bool,
        options: &LinkUriOptions,
    ) -> Result<u16, LinkError> {
        if !self.is_running() {
            return Err(LinkError::Protocol("not started".to_string()));
        }
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        self.listeners.write().push(local_addr);
        let protocol = if secure { "wss" } else { "ws" };
        info!(addr = %local_addr, protocol, "WebSocket listener started");

        let links = Arc::clone(self);
        let password = options.password.clone();
        let priority = options.priority;
        let acceptor = if secure {
            Some(self.tls_acceptor()?)
        } else {
            None
        };
        let handle = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, remote_addr)) => {
                        let links = Arc::clone(&links);
                        let password = password.clone();
                        let acceptor = acceptor.clone();
                        tokio::spawn(async move {
                            let result = async {
                                let local_addr = stream.local_addr()?;
                                if let Some(acceptor) = acceptor {
                                    let tls = acceptor.accept(stream).await.map_err(|e| {
                                        LinkError::Tls(e.to_string())
                                    })?;
                                    match accept_ygg_websocket_or_health(tls).await? {
                                        Some(ws) => links
                                            .adopt_stream(
                                                ws,
                                                format!("{protocol}://{remote_addr}"),
                                                protocol,
                                                remote_addr,
                                                local_addr,
                                                "",
                                                LinkType::Incoming,
                                                priority,
                                                &password,
                                                false,
                                            )
                                            .await
                                            .map(|_| ()),
                                        None => Ok(()),
                                    }
                                } else {
                                    match accept_ygg_websocket_or_health(stream).await? {
                                        Some(ws) => links
                                            .adopt_stream(
                                                ws,
                                                format!("{protocol}://{remote_addr}"),
                                                protocol,
                                                remote_addr,
                                                local_addr,
                                                "",
                                                LinkType::Incoming,
                                                priority,
                                                &password,
                                                false,
                                            )
                                            .await
                                            .map(|_| ()),
                                        None => Ok(()),
                                    }
                                }
                            }
                            .await;
                            if let Err(e) = result {
                                debug!(addr = %remote_addr, error = %e, "Incoming WebSocket connection failed");
                            }
                        });
                    }
                    Err(e) => {
                        warn!(error = %e, "WebSocket accept error");
                        break;
                    }
                }
            }
        });
        self.register_listener_task(
            &[
                &format!("{protocol}://{local_addr}"),
                &format!("{local_addr}"),
            ],
            &handle,
        );
        Ok(local_addr.port())
    }

    async fn listen_quic(
        self: &Arc<Self>,
        addr: SocketAddr,
        options: &LinkUriOptions,
    ) -> Result<u16, LinkError> {
        if !self.is_running() {
            return Err(LinkError::Protocol("not started".to_string()));
        }
        let (cert, key) = self.tls_identity()?;
        let endpoint = create_server_endpoint(addr, cert, key)?;
        let local_addr = endpoint.local_addr()?;
        self.listeners.write().push(local_addr);
        info!(addr = %local_addr, "QUIC listener started");

        let links = Arc::clone(self);
        let password = options.password.clone();
        let priority = options.priority;
        let handle = tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let links = Arc::clone(&links);
                let password = password.clone();
                let local_addr = local_addr;
                tokio::spawn(async move {
                    let result = async {
                        let conn = incoming.await.map_err(|e| {
                            LinkError::Protocol(format!("QUIC accept failed: {e}"))
                        })?;
                        let remote_addr = conn.remote_address();
                        let (send, recv) = tokio::time::timeout(
                            Duration::from_secs(5),
                            conn.accept_bi(),
                        )
                        .await
                        .map_err(|_| LinkError::Timeout)?
                        .map_err(|e| {
                            LinkError::Protocol(format!("failed to accept QUIC stream: {e}"))
                        })?;
                        let stream = QuicBiStream::new(send, recv, conn, None);
                        links
                            .adopt_stream(
                                stream,
                                format!("quic://{remote_addr}"),
                                "quic",
                                remote_addr,
                                local_addr,
                                "",
                                LinkType::Incoming,
                                priority,
                                &password,
                                false,
                            )
                            .await
                            .map(|_| ())
                    }
                    .await;
                    if let Err(e) = result {
                        debug!(error = %e, "Incoming QUIC connection failed");
                    }
                });
            }
        });
        self.register_listener_task(
            &[&format!("quic://{local_addr}"), &format!("{local_addr}")],
            &handle,
        );
        Ok(local_addr.port())
    }

    #[cfg(unix)]
    async fn listen_unix(
        self: &Arc<Self>,
        uri: &str,
        options: &LinkUriOptions,
    ) -> Result<u16, LinkError> {
        if !self.is_running() {
            return Err(LinkError::Protocol("not started".to_string()));
        }
        let path = unix_path_from_uri(uri)?;
        if std::path::Path::new(&path).exists() {
            let _ = std::fs::remove_file(&path);
        }
        if let Some(parent) = std::path::Path::new(&path).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let listener = tokio::net::UnixListener::bind(&path)?;
        info!(path = %path, "Unix listener started");

        let links = Arc::clone(self);
        let password = options.password.clone();
        let priority = options.priority;
        let uri_owned = uri.to_string();
        let handle = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _addr)) => {
                        let links = Arc::clone(&links);
                        let password = password.clone();
                        let uri_owned = uri_owned.clone();
                        tokio::spawn(async move {
                            let placeholder = unix_placeholder_addr();
                            if let Err(e) = links
                                .adopt_stream(
                                    stream,
                                    uri_owned,
                                    "unix",
                                    placeholder,
                                    placeholder,
                                    "",
                                    LinkType::Incoming,
                                    priority,
                                    &password,
                                    false,
                                )
                                .await
                            {
                                debug!(error = %e, "Incoming Unix connection failed");
                            }
                        });
                    }
                    Err(e) => {
                        warn!(error = %e, "Unix accept error");
                        break;
                    }
                }
            }
        });
        self.register_listener_task(&[uri, &path], &handle);
        Ok(0)
    }

    async fn adopt_tcp_stream(
        &self,
        stream: TcpStream,
        remote_addr: SocketAddr,
        protocol: &str,
        link_type: LinkType,
        priority: u8,
        password: &[u8],
        outbound: bool,
    ) -> Result<PublicKey, LinkError> {
        let local_addr = stream.local_addr()?;
        let uri = format!("{protocol}://{remote_addr}");
        self.adopt_stream(
            stream,
            uri,
            protocol,
            remote_addr,
            local_addr,
            "",
            link_type,
            priority,
            password,
            outbound,
        )
        .await
    }

    /// Run the Yggdrasil handshake on a connected byte stream and track the peer.
    pub async fn adopt_stream<S>(
        &self,
        mut stream: S,
        uri: String,
        protocol: &str,
        remote_addr: SocketAddr,
        local_addr: SocketAddr,
        sintf: &str,
        link_type: LinkType,
        priority: u8,
        password: &[u8],
        outbound: bool,
    ) -> Result<PublicKey, LinkError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if !self.is_running() {
            return Err(LinkError::Protocol("not started".to_string()));
        }

        {
            let links = self.links.read();
            if let Some(state) = links.get(&uri) {
                if state.conn.is_some() {
                    return Err(LinkError::Protocol("already connected".to_string()));
                }
            }
        }

        let metadata = perform_handshake(&mut stream, &self.private_key, priority, password)
            .await
            .map_err(|e| LinkError::Protocol(e.to_string()))?;

        if let Ok(options) = parse_link_uri_options(&uri) {
            if !options.pinned_keys.is_empty()
                && !options
                    .pinned_keys
                    .iter()
                    .any(|k| k == &metadata.public_key)
            {
                return Err(LinkError::PinnedKey);
            }
        }

        if !self.is_key_allowed(&metadata.public_key) {
            return Err(LinkError::Protocol(format!(
                "public key {} not in allowed list",
                hex::encode(metadata.public_key.as_bytes())
            )));
        }

        if self.has_active_connection(&metadata.public_key) {
            return Err(LinkError::Protocol(
                "duplicate connection already active".to_string(),
            ));
        }

        let ipv6_addr = yggdrasil_address::addr_for_key(&metadata.public_key)
            .map(|a| a.to_string())
            .unwrap_or_default();
        let effective_priority = std::cmp::max(priority, metadata.priority);
        let peer_port = self.allocate_peer_port();
        let remote_key = metadata.public_key.clone();

        info!(
            peer = %hex::encode(&metadata.public_key.as_bytes()[..8]),
            addr = %ipv6_addr,
            source = %local_addr,
            peer_port = peer_port,
            protocol = protocol,
            outbound = outbound,
            "Connected"
        );

        let metrics = Arc::new(LinkMetrics::new());

        let info = LinkInfo {
            uri: uri.clone(),
            remote_key: remote_key.clone(),
            remote_addr_v6: ipv6_addr.clone(),
            remote_addr,
            local_addr,
            peer_port,
            link_type,
            protocol: protocol.to_string(),
            outbound,
            priority: effective_priority,
            established: Instant::now(),
            last_error: None,
            last_error_time: None,
        };

        let (outgoing_tx, outgoing_rx, peer_event_tx, event_rx) = create_peer_channels();
        let metrics_for_task = Arc::clone(&metrics);
        let info_for_state = info.clone();
        let private_key = self.private_key.clone();
        let protocol_owned = protocol.to_string();
        let sintf_owned = sintf.to_string();

        let handle = tokio::spawn(async move {
            let handler = PeerHandler::new(
                stream,
                private_key,
                metadata.public_key,
                peer_port,
                outgoing_rx,
                peer_event_tx,
            )
            .with_metrics(metrics_for_task.clone());

            if let Err(e) = handler.run().await {
                debug!(error = ?e, "Peer handler finished with error");
            }

            metrics_for_task.alive.store(false, Ordering::SeqCst);
        });

        {
            let mut links = self.links.write();
            links.insert(
                uri.clone(),
                LinkState {
                    uri,
                    sintf: sintf_owned,
                    link_type,
                    protocol: protocol_owned,
                    conn: Some(Arc::new(LinkConnection {
                        info: info_for_state,
                        metrics,
                        task: handle,
                    })),
                    last_error: None,
                    last_error_time: None,
                },
            );
        }

        let _ = self.event_tx.send(PeerConnectedEvent {
            public_key: remote_key.clone(),
            ipv6_addr,
            remote_addr,
            local_addr,
            priority: effective_priority,
            outbound,
            peer_port,
            outgoing_tx,
            event_rx,
        });

        Ok(remote_key)
    }

    /// Keep retrying a configured peer with exponential backoff, matching Go.
    pub fn spawn_persistent_peer(self: &Arc<Self>, uri: String, sintf: String) {
        if uri.trim().is_empty() {
            warn!("ignoring empty persistent peer URI");
            return;
        }
        let options = match parse_link_uri_options(&uri) {
            Ok(options) => options,
            Err(e) => {
                warn!(uri = %endpoint_for_log(&uri), error = %e, "Invalid persistent peer URI");
                return;
            }
        };
        {
            let mut map = self.links.write();
            map.entry(uri.clone()).or_insert_with(|| LinkState {
                uri: uri.clone(),
                sintf: sintf.clone(),
                link_type: LinkType::Persistent,
                protocol: uri_scheme(&uri),
                conn: None,
                last_error: None,
                last_error_time: None,
            });
        }
        let links = Arc::clone(self);
        tokio::spawn(async move {
            let mut backoff = Duration::from_secs(2);
            loop {
                if !links.is_running() {
                    break;
                }
                match links
                    .connect_uri(
                        &uri,
                        &sintf,
                        LinkType::Persistent,
                        options.priority,
                        &options.password,
                    )
                    .await
                {
                    Ok(key) => {
                        backoff = Duration::from_secs(2);
                        while links.is_running() && links.has_active_connection(&key) {
                            tokio::time::sleep(Duration::from_secs(1)).await;
                        }
                    }
                    Err(LinkError::EmptyUri)
                    | Err(LinkError::PriorityInvalid)
                    | Err(LinkError::PasswordInvalid)
                    | Err(LinkError::MaxBackoffInvalid)
                    | Err(LinkError::PinnedKeyInvalid) => {
                        warn!(uri = %endpoint_for_log(&uri), "Persistent peer URI rejected, not retrying");
                        break;
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        if msg.contains("connection to self") {
                            warn!(uri = %endpoint_for_log(&uri), "Persistent peer is this node, not retrying");
                            break;
                        }
                        {
                            let mut map = links.links.write();
                            if let Some(state) = map.get_mut(&uri) {
                                state.last_error = Some(msg.clone());
                                state.last_error_time = Some(Instant::now());
                            }
                        }
                        debug!(uri = %endpoint_for_log(&uri), error = %e, "Persistent peer connect failed");
                        tokio::time::sleep(backoff).await;
                        backoff = backoff.saturating_mul(2).min(options.max_backoff);
                    }
                }
            }
        });
    }

    /// Accept incoming connections.
    async fn accept_loop(
        links: Arc<Links>,
        listener: TcpListener,
        acceptor: TlsAcceptor,
        private_key: PrivateKey,
        _public_key: PublicKey,
        event_tx: mpsc::UnboundedSender<PeerConnectedEvent>,
        password: Vec<u8>,
        allowed_keys: HashMap<[u8; 32], ()>,
        peer_port_allocator: Arc<AtomicU64>,
    ) {
        loop {
            match listener.accept().await {
                Ok((stream, remote_addr)) => {
                    let acceptor = acceptor.clone();
                    let private_key = private_key.clone();
                    let event_tx = event_tx.clone();
                    let password = password.clone();
                    let allowed_keys = allowed_keys.clone();
                    let peer_port_allocator = peer_port_allocator.clone();

                    let links = Arc::clone(&links);
                    tokio::spawn(async move {
                        trace!(addr = %remote_addr, "Accepting incoming TLS connection");
                        if let Err(e) = Self::handle_incoming(
                            links,
                            stream,
                            acceptor,
                            private_key,
                            event_tx,
                            password,
                            allowed_keys,
                            peer_port_allocator,
                        )
                        .await
                        {
                            debug!(addr = %remote_addr, error = %e, "Incoming connection failed");
                        }
                    });
                }
                Err(e) => {
                    warn!(error = %e, "Accept error");
                    break;
                }
            }
        }
    }

    /// Handle an incoming TLS connection.
    async fn handle_incoming(
        links: Arc<Links>,
        stream: TcpStream,
        acceptor: TlsAcceptor,
        _private_key: PrivateKey,
        _event_tx: mpsc::UnboundedSender<PeerConnectedEvent>,
        password: Vec<u8>,
        _allowed_keys: HashMap<[u8; 32], ()>,
        _peer_port_allocator: Arc<AtomicU64>,
    ) -> Result<(), LinkError> {
        let remote_addr = stream.peer_addr()?;
        let local_addr = stream.local_addr()?;

        trace!(
            remote_addr = %remote_addr,
            local_addr = %local_addr,
            "Starting TLS handshake for incoming connection"
        );

        let tls_stream = acceptor.accept(stream).await.map_err(|e| {
            trace!(error = %e, "TLS accept failed");
            LinkError::Tls(e.to_string())
        })?;

        links
            .adopt_stream(
                tls_stream,
                format!("tls://{remote_addr}"),
                "tls",
                remote_addr,
                local_addr,
                "",
                LinkType::Incoming,
                0,
                &password,
                false,
            )
            .await
            .map(|_| ())
    }

    /// Connect to a peer at the given address.
    pub async fn connect(
        &self,
        addr: SocketAddr,
        sintf: &str,
        link_type: LinkType,
        priority: u8,
        password: &[u8],
    ) -> Result<PublicKey, LinkError> {
        self.connect_with_uri(
            &format!("tls://{}", addr),
            addr,
            sintf,
            link_type,
            priority,
            password,
            None,
        )
        .await
    }

    async fn connect_with_uri(
        &self,
        uri: &str,
        addr: SocketAddr,
        sintf: &str,
        link_type: LinkType,
        priority: u8,
        password: &[u8],
        sni: Option<&str>,
    ) -> Result<PublicKey, LinkError> {
        let (tls_stream, remote_addr, local_addr) = dial_tls(addr, sni, sintf).await?;
        self.adopt_stream(
            tls_stream,
            uri.to_string(),
            "tls",
            remote_addr,
            local_addr,
            sintf,
            link_type,
            priority,
            password,
            true,
        )
        .await
    }

    /// Connect to a peer using a URI (e.g. tls://host:port, tcp://host:port).
    pub async fn connect_uri(
        &self,
        uri: &str,
        sintf: &str,
        link_type: LinkType,
        priority: u8,
        password: &[u8],
    ) -> Result<PublicKey, LinkError> {
        if uri.trim().is_empty() {
            return Err(LinkError::EmptyUri);
        }

        let options = parse_link_uri_options(uri)?;
        let priority = if options.priority != 0 {
            options.priority
        } else {
            priority
        };
        let password = if !options.password.is_empty() {
            options.password.clone()
        } else {
            password.to_vec()
        };

        // Parse protocol scheme
        let protocol = if let Some(scheme_end) = uri.find("://") {
            &uri[..scheme_end]
        } else {
            return Err(LinkError::Protocol(
                "URI missing protocol scheme (e.g., tls://)".to_string(),
            ));
        };

        match protocol {
            "tls" => {
                let socket = resolve_uri_socket(uri)?;
                self.connect_with_uri(
                    uri,
                    socket,
                    sintf,
                    link_type,
                    priority,
                    &password,
                    options.tls_sni.as_deref(),
                )
                .await
            }
            "tcp" => {
                let socket = resolve_uri_socket(uri)?;
                let (stream, remote_addr, local_addr) = dial_tcp_on(socket, sintf).await?;
                self.adopt_stream(
                    stream,
                    uri.to_string(),
                    "tcp",
                    remote_addr,
                    local_addr,
                    sintf,
                    link_type,
                    priority,
                    &password,
                    true,
                )
                .await
            }
            "quic" => {
                self.connect_quic(
                    uri,
                    resolve_uri_socket(uri)?,
                    sintf,
                    link_type,
                    priority,
                    &password,
                    options.tls_sni.as_deref(),
                )
                .await
            }
            "ws" => {
                self.connect_ws(uri, false, sintf, link_type, priority, &password, options.origin.as_deref())
                    .await
            }
            "wss" => {
                self.connect_ws(uri, true, sintf, link_type, priority, &password, options.origin.as_deref())
                    .await
            }
            #[cfg(unix)]
            "unix" => self.connect_unix(uri, sintf, link_type, priority, &password).await,
            "socks" => {
                self.connect_socks(uri, false, sintf, link_type, priority, &password, options.tls_sni.as_deref())
                    .await
            }
            "sockstls" => {
                self.connect_socks(uri, true, sintf, link_type, priority, &password, options.tls_sni.as_deref())
                    .await
            }
            _ => Err(LinkError::Protocol(format!(
                "unsupported protocol: {}",
                protocol
            ))),
        }
    }

    async fn connect_quic(
        &self,
        uri: &str,
        addr: SocketAddr,
        sintf: &str,
        link_type: LinkType,
        priority: u8,
        password: &[u8],
        sni: Option<&str>,
    ) -> Result<PublicKey, LinkError> {
        let bind = if addr.is_ipv6() {
            SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0], 0))
        } else {
            SocketAddr::from(([0, 0, 0, 0], 0))
        };
        let endpoint = create_client_endpoint(bind)?;
        let server_name = sni.unwrap_or("yggdrasil");
        let conn = endpoint
            .connect(addr, server_name)
            .map_err(|e| LinkError::Protocol(format!("QUIC connect: {e}")))?
            .await
            .map_err(|e| LinkError::Protocol(format!("QUIC handshake: {e}")))?;
        let remote_addr = conn.remote_address();
        let local_addr = endpoint.local_addr().unwrap_or(bind);
        let (send, recv) = conn
            .open_bi()
            .await
            .map_err(|e| LinkError::Protocol(format!("failed to open QUIC stream: {e}")))?;
        let stream = QuicBiStream::new(send, recv, conn, Some(endpoint));
        self.adopt_stream(
            stream,
            uri.to_string(),
            "quic",
            remote_addr,
            local_addr,
            sintf,
            link_type,
            priority,
            password,
            true,
        )
        .await
    }

    async fn connect_ws(
        &self,
        uri: &str,
        secure: bool,
        sintf: &str,
        link_type: LinkType,
        priority: u8,
        password: &[u8],
        origin: Option<&str>,
    ) -> Result<PublicKey, LinkError> {
        let addr = resolve_uri_socket(uri)?;
        let (tcp, remote_addr, local_addr) = dial_tcp_on(addr, sintf).await?;
        let protocol = if secure { "wss" } else { "ws" };
        if secure {
            let tls = wrap_client_tls(tcp, None).await?;
            let ws = connect_ygg_websocket(tls, uri, origin).await?;
            self.adopt_stream(
                ws,
                uri.to_string(),
                protocol,
                remote_addr,
                local_addr,
                sintf,
                link_type,
                priority,
                password,
                true,
            )
            .await
        } else {
            let ws = connect_ygg_websocket(tcp, uri, origin).await?;
            self.adopt_stream(
                ws,
                uri.to_string(),
                protocol,
                remote_addr,
                local_addr,
                sintf,
                link_type,
                priority,
                password,
                true,
            )
            .await
        }
    }

    async fn connect_socks(
        &self,
        uri: &str,
        wrap_tls: bool,
        sintf: &str,
        link_type: LinkType,
        priority: u8,
        password: &[u8],
        sni: Option<&str>,
    ) -> Result<PublicKey, LinkError> {
        let target = parse_socks_uri(uri)?;
        let stream = socks5_dial(&target).await?;
        let remote_addr = stream.peer_addr().unwrap_or(target.proxy);
        let local_addr = stream
            .local_addr()
            .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
        let protocol = if wrap_tls { "sockstls" } else { "socks" };
        if wrap_tls {
            let tls = wrap_client_tls(stream, sni).await?;
            self.adopt_stream(
                tls,
                uri.to_string(),
                protocol,
                remote_addr,
                local_addr,
                sintf,
                link_type,
                priority,
                password,
                true,
            )
            .await
        } else {
            self.adopt_stream(
                stream,
                uri.to_string(),
                protocol,
                remote_addr,
                local_addr,
                sintf,
                link_type,
                priority,
                password,
                true,
            )
            .await
        }
    }

    #[cfg(unix)]
    async fn connect_unix(
        &self,
        uri: &str,
        sintf: &str,
        link_type: LinkType,
        priority: u8,
        password: &[u8],
    ) -> Result<PublicKey, LinkError> {
        let path = unix_path_from_uri(uri)?;
        let stream = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::UnixStream::connect(&path),
        )
        .await
        .map_err(|_| LinkError::Timeout)?
        .map_err(LinkError::Io)?;
        let placeholder = unix_placeholder_addr();
        self.adopt_stream(
            stream,
            uri.to_string(),
            "unix",
            placeholder,
            placeholder,
            sintf,
            link_type,
            priority,
            password,
            true,
        )
        .await
    }

    /// Disconnect from a peer by URI. Returns true if a connection was found and aborted.
    pub fn disconnect(&self, uri: &str) -> Result<bool, LinkError> {
        let mut links = self.links.write();
        if let Some(state) = links.get_mut(uri) {
            if let Some(conn) = state.conn.take() {
                conn.metrics.alive.store(false, Ordering::SeqCst);
                conn.task.abort();
                return Ok(true);
            }
        }

        Ok(false)
    }

    /// Get information about all tracked links, including down persistent peers.
    pub fn get_links(&self) -> Vec<LinkSummary> {
        let links = self.links.read();
        let total = links.len();
        let summaries: Vec<LinkSummary> = links
            .values()
            .filter_map(|state| {
                if let Some(c) = state.conn.as_ref() {
                    c.metrics.tick_rates(Duration::from_secs(1));
                    let mut info = c.info.clone();
                    if info.last_error.is_none() {
                        info.last_error = state.last_error.clone();
                        info.last_error_time = state.last_error_time;
                    }
                    Some(LinkSummary {
                        info,
                        rx_bytes: c.metrics.rx.load(Ordering::Relaxed),
                        tx_bytes: c.metrics.tx.load(Ordering::Relaxed),
                        rx_rate: c.metrics.rx_rate.load(Ordering::Relaxed),
                        tx_rate: c.metrics.tx_rate.load(Ordering::Relaxed),
                        alive: c.metrics.alive.load(Ordering::Relaxed),
                        rtt_us: c.metrics.rtt_us.load(Ordering::Relaxed),
                    })
                } else if state.link_type == LinkType::Persistent {
                    Some(down_persistent_summary(state))
                } else {
                    None
                }
            })
            .collect();

        debug!(
            total_stored = total,
            returned = summaries.len(),
            "get_links() called"
        );

        summaries
    }

    /// Count active connections.
    pub fn connection_count(&self) -> usize {
        let links = self.links.read();
        links.values().filter(|state| state.conn.is_some()).count()
    }

    /// Update the RTT measurement for a connection identified by peer key and port.
    pub fn update_rtt(&self, key: &PublicKey, port: PeerPort, rtt: Duration) {
        let rtt_us = rtt.as_micros() as u64;
        let links = self.links.read();

        // Prefer matching by both key and port for uniqueness.
        for state in links.values() {
            if let Some(conn) = &state.conn {
                if conn.info.remote_key == *key && conn.info.peer_port == port {
                    conn.metrics.rtt_us.store(rtt_us, Ordering::Relaxed);
                    return;
                }
            }
        }

        // Fallback: update first link matching the key if port lookup failed.
        for state in links.values() {
            if let Some(conn) = &state.conn {
                if conn.info.remote_key == *key {
                    conn.metrics.rtt_us.store(rtt_us, Ordering::Relaxed);
                    return;
                }
            }
        }
    }

    /// Get listener addresses.
    pub fn get_listeners(&self) -> Vec<SocketAddr> {
        self.listeners.read().clone()
    }

    /// Stop a listener previously started by `listen` / `listen_uri`.
    ///
    /// `key` may be the original listen URI, the bound `host:port`, or the
    /// multicast interface name.
    pub fn stop_listener(&self, key: &str) -> bool {
        let mut tasks = self.listener_tasks.write();
        let mut matched = Vec::new();
        for k in tasks.keys() {
            if k == key || k.ends_with(&format!("|{key}")) || k.starts_with(key) {
                matched.push(k.clone());
            }
        }
        let mut stopped = false;
        for k in matched {
            if let Some(handle) = tasks.remove(&k) {
                handle.abort();
                stopped = true;
            }
        }
        stopped
    }

    /// Add RX/TX bytes on live links (tests and rate-tick proof).
    pub fn add_test_bytes(&self, rx: u64, tx: u64) {
        let links = self.links.read();
        for state in links.values() {
            if let Some(c) = &state.conn {
                c.metrics.rx.fetch_add(rx, Ordering::Relaxed);
                c.metrics.tx.fetch_add(tx, Ordering::Relaxed);
            }
        }
    }

    /// Force a rate tick ignoring the 1s minimum (tests).
    pub fn force_tick_rates(&self) {
        let links = self.links.read();
        for state in links.values() {
            if let Some(c) = &state.conn {
                c.metrics.tick_rates(Duration::from_millis(0));
            }
        }
    }

    fn register_listener_task(&self, keys: &[&str], task: &JoinHandle<()>) {
        let abort = task.abort_handle();
        let mut tasks = self.listener_tasks.write();
        for key in keys {
            if !key.is_empty() {
                tasks.insert((*key).to_string(), abort.clone());
            }
        }
    }
}

fn down_persistent_summary(state: &LinkState) -> LinkSummary {
    let dummy = SocketAddr::from(([0, 0, 0, 0], 0));
    LinkSummary {
        info: LinkInfo {
            uri: state.uri.clone(),
            remote_key: PublicKey::from([0u8; 32]),
            remote_addr_v6: String::new(),
            remote_addr: dummy,
            local_addr: dummy,
            peer_port: 0,
            link_type: state.link_type,
            protocol: state.protocol.clone(),
            outbound: true,
            priority: 0,
            established: Instant::now(),
            last_error: state.last_error.clone(),
            last_error_time: state.last_error_time,
        },
        rx_bytes: 0,
        tx_bytes: 0,
        rx_rate: 0,
        tx_rate: 0,
        alive: false,
        rtt_us: 0,
    }
}

/// Generate a self-signed certificate for TLS.
fn generate_self_signed_cert(
    _public_key: &PublicKey,
) -> Result<
    (
        CertificateDer<'static>,
        rustls::pki_types::PrivateKeyDer<'static>,
    ),
    LinkError,
> {
    use rcgen::{CertificateParams, KeyPair};

    // Generate a new key pair for the certificate
    // Note: Yggdrasil-go uses the Ed25519 key directly, but rustls requires different key types
    // We generate an ECDSA key for TLS (this is just for transport encryption, not node identity)
    let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| LinkError::Tls(format!("failed to generate key pair: {}", e)))?;

    let mut params = CertificateParams::new(vec!["yggdrasil".to_string()])
        .map_err(|e| LinkError::Tls(format!("failed to create cert params: {}", e)))?;

    // Set a reasonable validity period
    params.not_before = time::OffsetDateTime::now_utc();
    params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(365 * 10);

    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| LinkError::Tls(format!("failed to generate certificate: {}", e)))?;

    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der()),
    );

    Ok((cert_der, key_der))
}

/// Wrapper that implements the ListenerFactory trait for Links.
/// This allows the multicast module to create TLS listeners via the Links manager.
pub struct LinksListenerFactory {
    links: Arc<Links>,
}

impl LinksListenerFactory {
    /// Create a new listener factory wrapping the Links manager.
    pub fn new(links: Arc<Links>) -> Self {
        Self { links }
    }
}

#[async_trait]
impl yggdrasil_multicast::ListenerFactory for LinksListenerFactory {
    async fn listen(
        &self,
        addr: SocketAddrV6,
        interface: &str,
        password: &[u8],
        _priority: u8,
    ) -> Result<u16, Box<dyn std::error::Error + Send + Sync>> {
        let port = self
            .links
            .listen(SocketAddr::V6(addr), interface, password)
            .await?;
        Ok(port)
    }

    async fn stop_listener(&self, interface: &str) {
        self.links.stop_listener(interface);
    }
}

/// Minimum `?maxbackoff=` duration accepted in a peering URI.
pub const MINIMUM_BACKOFF: Duration = Duration::from_secs(5);

/// Parsed query options from a peering or listen URI.
#[derive(Debug, Clone)]
pub struct LinkUriOptions {
    pub priority: u8,
    pub password: Vec<u8>,
    pub max_backoff: Duration,
    pub tls_sni: Option<String>,
    pub origin: Option<String>,
    /// Ed25519 keys from `?key=` that the remote must match after handshake.
    pub pinned_keys: Vec<PublicKey>,
}

impl Default for LinkUriOptions {
    fn default() -> Self {
        Self {
            priority: 0,
            password: Vec::new(),
            max_backoff: Duration::from_secs(1 << 12),
            tls_sni: None,
            origin: None,
            pinned_keys: Vec::new(),
        }
    }
}

/// Parse URI query options used by Listen/Peers, matching yggdrasil-go.
pub fn parse_link_uri_options(uri: &str) -> Result<LinkUriOptions, LinkError> {
    let parsed = url::Url::parse(uri).map_err(|e| LinkError::Protocol(e.to_string()))?;
    let mut options = LinkUriOptions::default();

    for (key, value) in parsed.query_pairs() {
        match key.as_ref() {
            "priority" => {
                options.priority = value
                    .parse::<u8>()
                    .map_err(|_| LinkError::PriorityInvalid)?;
            }
            "password" => {
                if value.len() > 64 {
                    return Err(LinkError::PasswordInvalid);
                }
                options.password = value.as_bytes().to_vec();
            }
            "maxbackoff" => {
                let secs = parse_go_duration(&value)?;
                if secs < MINIMUM_BACKOFF {
                    return Err(LinkError::MaxBackoffInvalid);
                }
                options.max_backoff = secs;
            }
            "sni" => {
                if value.parse::<std::net::IpAddr>().is_err() {
                    options.tls_sni = Some(value.into_owned());
                }
            }
            "origin" => {
                options.origin = Some(value.into_owned());
            }
            "key" => {
                let raw = hex::decode(value.trim()).map_err(|_| LinkError::PinnedKeyInvalid)?;
                let pk = PublicKey::from_bytes(&raw).map_err(|_| LinkError::PinnedKeyInvalid)?;
                options.pinned_keys.push(pk);
            }
            _ => {}
        }
    }

    if options.tls_sni.is_none() {
        if let Some(host) = parsed.host_str() {
            if host.parse::<std::net::IpAddr>().is_err() {
                options.tls_sni = Some(host.to_string());
            }
        }
    }

    Ok(options)
}

fn uri_scheme(uri: &str) -> String {
    uri.split("://")
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn resolve_uri_socket(uri: &str) -> Result<SocketAddr, LinkError> {
    let host = host_port_from_uri(uri)?;
    let mut addrs = host
        .to_socket_addrs()
        .map_err(|e| LinkError::Io(std::io::Error::new(std::io::ErrorKind::Other, e)))?;
    addrs
        .next()
        .ok_or_else(|| LinkError::Protocol("URI did not resolve to an address".to_string()))
}

async fn dial_tcp_on(
    addr: SocketAddr,
    sintf: &str,
) -> Result<(TcpStream, SocketAddr, SocketAddr), LinkError> {
    let stream = if sintf.is_empty() {
        tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr))
            .await
            .map_err(|_| LinkError::Timeout)?
            .map_err(LinkError::Io)?
    } else {
        let std_stream = tokio::task::block_in_place(|| {
            bind_and_connect_tcp(addr, sintf)
        })?;
        std_stream.set_nonblocking(true)?;
        TcpStream::from_std(std_stream)?
    };
    let local_addr = stream.local_addr()?;
    let remote_addr = stream.peer_addr()?;
    Ok((stream, remote_addr, local_addr))
}

/// Apply InterfacePeers source-interface bind. No-op on Windows.
pub fn apply_source_interface(
    socket: &socket2::Socket,
    iface: &str,
) -> Result<(), LinkError> {
    if iface.is_empty() {
        return Ok(());
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        socket
            .bind_device(Some(iface.as_bytes()))
            .map_err(LinkError::Io)?;
        return Ok(());
    }
    #[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
    {
        let _ = (socket, iface);
        // Zone/index bind is applied via SocketAddrV6 scope_id at connect time.
        return Ok(());
    }
    #[cfg(not(unix))]
    {
        let _ = (socket, iface);
        Ok(())
    }
}

fn bind_and_connect_tcp(addr: SocketAddr, sintf: &str) -> Result<std::net::TcpStream, LinkError> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))
        .map_err(LinkError::Io)?;
    apply_source_interface(&socket, sintf)?;
    socket.set_nonblocking(false).map_err(LinkError::Io)?;
    let sock_addr = socket2::SockAddr::from(addr);
    socket.connect(&sock_addr).map_err(LinkError::Io)?;
    Ok(socket.into())
}

/// Whether a source-interface bind should be applied (unit coverage of the hook).
pub fn source_interface_bind_needed(iface: &str) -> bool {
    !iface.is_empty()
}

async fn wrap_client_tls(
    stream: TcpStream,
    sni: Option<&str>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, LinkError> {
    let tls_config = create_insecure_client_config();
    let connector = tokio_rustls::TlsConnector::from(tls_config);
    let name = sni.unwrap_or("yggdrasil");
    let server_name = rustls::pki_types::ServerName::try_from(name.to_string())
        .map_err(|e| LinkError::Tls(e.to_string()))?;
    connector
        .connect(server_name, stream)
        .await
        .map_err(|e| LinkError::Tls(format!("tls handshake {e}")))
}

async fn dial_tls(
    addr: SocketAddr,
    sni: Option<&str>,
    sintf: &str,
) -> Result<
    (
        tokio_rustls::client::TlsStream<TcpStream>,
        SocketAddr,
        SocketAddr,
    ),
    LinkError,
> {
    let (stream, remote_addr, local_addr) = dial_tcp_on(addr, sintf).await?;
    let tls = wrap_client_tls(stream, sni).await?;
    Ok((tls, remote_addr, local_addr))
}

#[cfg(unix)]
fn unix_path_from_uri(uri: &str) -> Result<String, LinkError> {
    let parsed = url::Url::parse(uri).map_err(|e| LinkError::Protocol(e.to_string()))?;
    let path = parsed.path();
    if path.is_empty() {
        return Err(LinkError::Protocol("unix URI missing path".to_string()));
    }
    Ok(path.to_string())
}

#[cfg(unix)]
fn unix_placeholder_addr() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 0))
}

fn host_port_from_uri(uri: &str) -> Result<String, LinkError> {
    let parsed = url::Url::parse(uri).map_err(|e| LinkError::Protocol(e.to_string()))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| LinkError::Protocol("URI missing host".to_string()))?;
    let port = parsed.port().unwrap_or(0);
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.contains(':') {
        Ok(format!("[{}]:{}", host, port))
    } else {
        Ok(format!("{}:{}", host, port))
    }
}

/// Parse Go-style duration strings such as `5s`, `1m`, `1h`.
fn parse_go_duration(value: &str) -> Result<Duration, LinkError> {
    let value = value.trim();
    if value.is_empty() {
        return Err(LinkError::MaxBackoffInvalid);
    }
    let mut num_end = 0;
    for (i, c) in value.char_indices() {
        if c.is_ascii_digit() || c == '.' {
            num_end = i + c.len_utf8();
        } else {
            break;
        }
    }
    if num_end == 0 {
        return Err(LinkError::MaxBackoffInvalid);
    }
    let n: f64 = value[..num_end]
        .parse()
        .map_err(|_| LinkError::MaxBackoffInvalid)?;
    let unit = &value[num_end..];
    let secs = match unit {
        "ns" => n / 1_000_000_000.0,
        "us" | "µs" => n / 1_000_000.0,
        "ms" => n / 1_000.0,
        "s" => n,
        "m" => n * 60.0,
        "h" => n * 3600.0,
        _ => return Err(LinkError::MaxBackoffInvalid),
    };
    if !secs.is_finite() || secs < 0.0 {
        return Err(LinkError::MaxBackoffInvalid);
    }
    Ok(Duration::from_secs_f64(secs))
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn test_parse_link_uri_options() {
        let options = parse_link_uri_options(
            "tls://example.com:1234?priority=1&password=secret&maxbackoff=10s&sni=foo&origin=http://bar",
        )
        .unwrap();
        assert_eq!(options.priority, 1);
        assert_eq!(options.password, b"secret");
        assert_eq!(options.max_backoff, Duration::from_secs(10));
        assert_eq!(options.tls_sni.as_deref(), Some("foo"));
        assert_eq!(options.origin.as_deref(), Some("http://bar"));
    }

    #[test]
    fn test_sni_defaults_to_hostname() {
        let options = parse_link_uri_options("tls://peer.example:1234").unwrap();
        assert_eq!(options.tls_sni.as_deref(), Some("peer.example"));
    }

    #[test]
    fn test_maxbackoff_below_minimum_is_rejected() {
        let err = parse_link_uri_options("tls://example.com:1?maxbackoff=1s").unwrap_err();
        assert!(matches!(err, LinkError::MaxBackoffInvalid));
    }

    #[test]
    fn test_host_port_ignores_query() {
        assert_eq!(
            host_port_from_uri("tls://example.com:1234?password=x").unwrap(),
            "example.com:1234"
        );
        assert_eq!(
            host_port_from_uri("tls://[::1]:0?password=x").unwrap(),
            "[::1]:0"
        );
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

    #[test]
    fn parse_key_pins_ed25519() {
        let pk = PrivateKey::generate().public_key();
        let uri = format!("tcp://127.0.0.1:1?key={}", hex::encode(pk.as_bytes()));
        let options = parse_link_uri_options(&uri).unwrap();
        assert_eq!(options.pinned_keys, vec![pk]);
        let err = parse_link_uri_options("tcp://127.0.0.1:1?key=zz").unwrap_err();
        assert!(matches!(err, LinkError::PinnedKeyInvalid));
    }

    #[test]
    fn source_interface_bind_hook_covers_unix_and_empty() {
        assert!(source_interface_bind_needed("eth0"));
        assert!(!source_interface_bind_needed(""));
        let domain = socket2::Domain::IPV4;
        let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))
            .unwrap();
        apply_source_interface(&socket, "").unwrap();
        #[cfg(unix)]
        {
            // Applying a bind on a dummy name must not panic; linux may return an IO error.
            let _ = apply_source_interface(&socket, "lo");
        }
        #[cfg(not(unix))]
        {
            apply_source_interface(&socket, "Ethernet").unwrap();
        }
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
        assert!(a.stop_listener(listen), "stop_listener should match listen URI");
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
