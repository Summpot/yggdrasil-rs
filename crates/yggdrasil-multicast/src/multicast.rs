//! Multicast peer discovery implementation.

use std::collections::HashMap;
use std::io;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use network_interface::{NetworkInterface, NetworkInterfaceConfig};
use parking_lot::{Mutex, RwLock};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::AbortHandle;
use tracing::{debug, info, trace, warn};

use yggdrasil_types::PublicKey;
use yggdrasil_wire::peering::{compatible, peering_digest};

use crate::advertisement::MulticastAdvertisement;
use crate::config::MulticastConfig;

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

/// Errors that can occur during multicast operations.
#[derive(Debug, thiserror::Error)]
pub enum MulticastError {
    #[error("IO error: {0}")]
    Io(#[from] io::Error),
    #[error("Multicast already started")]
    AlreadyStarted,
    #[error("Failed to resolve address: {0}")]
    AddressResolve(String),
    #[error("Invalid configuration: {0}")]
    InvalidConfig(String),
}

/// Information about a discovered interface.
#[derive(Clone)]
pub struct MulticastInterface {
    /// Interface name.
    pub name: String,
    /// Interface index.
    pub index: u32,
    /// Link-local IPv6 addresses on this interface.
    pub addrs: Vec<Ipv6Addr>,
    /// Whether to send beacons on this interface.
    pub beacon: bool,
    /// Whether to listen for beacons on this interface.
    pub listen: bool,
    /// Port for the TLS listener.
    pub port: u16,
    /// Priority for this interface.
    pub priority: u8,
    /// Password for multicast peers.
    pub password: Vec<u8>,
    /// BLAKE2b hash for password verification.
    pub hash: Vec<u8>,
}

impl std::fmt::Debug for MulticastInterface {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MulticastInterface")
            .field("name", &self.name)
            .field("index", &self.index)
            .field("addrs", &self.addrs)
            .field("beacon", &self.beacon)
            .field("listen", &self.listen)
            .field("port", &self.port)
            .field("priority", &self.priority)
            .finish_non_exhaustive()
    }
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

mod announce;
mod interfaces;
use announce::ListenerInfo;

/// Multicast peer discovery module.
pub struct Multicast {
    /// Our public key.
    public_key: PublicKey,
    /// Configuration.
    config: MulticastConfig,
    /// Published together only after socket setup succeeds.
    tasks: Mutex<Option<[AbortHandle; 2]>>,
    /// Known interfaces.
    interfaces: RwLock<HashMap<String, MulticastInterface>>,
    /// Listener info per interface.
    listeners: RwLock<HashMap<String, ListenerInfo>>,
    /// Channel for discovered peers.
    peer_tx: mpsc::UnboundedSender<PeerDiscoveredEvent>,
    /// Factory for creating TLS listeners.
    listener_factory: RwLock<Option<Arc<dyn ListenerFactory>>>,
}

impl Multicast {
    /// Create a new multicast module.
    pub fn new(
        public_key: PublicKey,
        config: MulticastConfig,
    ) -> (Self, mpsc::UnboundedReceiver<PeerDiscoveredEvent>) {
        let (peer_tx, peer_rx) = mpsc::unbounded_channel();

        (
            Self {
                public_key,
                config,
                tasks: Mutex::new(None),
                interfaces: RwLock::new(HashMap::new()),
                listeners: RwLock::new(HashMap::new()),
                peer_tx,
                listener_factory: RwLock::new(None),
            },
            peer_rx,
        )
    }

    /// Set the listener factory for creating TLS listeners.
    pub fn set_listener_factory(&self, factory: Arc<dyn ListenerFactory>) {
        *self.listener_factory.write() = Some(factory);
    }

    /// Start the multicast module.
    pub async fn start(self: Arc<Self>) -> Result<(), MulticastError> {
        let mut tasks = self.tasks.lock();
        if tasks.is_some() {
            return Err(MulticastError::AlreadyStarted);
        }

        // Check if any interfaces are enabled
        let any_enabled = self.config.interfaces.iter().any(|i| i.beacon || i.listen);

        if !any_enabled {
            info!("No multicast interfaces enabled, not starting multicast module");
            return Ok(());
        }

        info!("Starting multicast module");

        // Parse the group address
        let group_addr: SocketAddrV6 = self
            .config
            .group_addr
            .parse()
            .map_err(|e| MulticastError::AddressResolve(format!("{}", e)))?;

        // Create the socket
        let socket = self.create_socket(group_addr.port())?;
        let socket = Arc::new(UdpSocket::from_std(socket.into())?);

        // Publish an initial snapshot before the admin and announcement
        // readers run. Only the receive loop refreshes it afterwards.
        self.update_interfaces();
        let listen = tokio::spawn(self.clone().listen_loop(socket.clone(), group_addr));
        let announce = tokio::spawn(self.clone().announce_loop(socket, group_addr));
        *tasks = Some([listen.abort_handle(), announce.abort_handle()]);
        Ok(())
    }

    /// Stop both tasks. Restarting cannot reactivate a previous loop.
    pub fn stop(&self) {
        let mut tasks = self.tasks.lock();
        if let Some(handles) = tasks.take() {
            for handle in handles {
                handle.abort();
            }
            info!("Stopped multicast module");
        }
    }

    /// Check if the module is running.
    pub fn is_running(&self) -> bool {
        self.tasks.lock().is_some()
    }

    /// Get the current interfaces.
    pub fn interfaces(&self) -> HashMap<String, MulticastInterface> {
        self.interfaces.read().clone()
    }

    /// Create the UDP socket for multicast.
    fn create_socket(&self, port: u16) -> Result<Socket, MulticastError> {
        let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;

        // Set socket options
        socket.set_reuse_address(true)?;

        #[cfg(any(unix, windows))]
        {
            let addr = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0);
            socket.bind(&addr.into())?;
        }

        socket.set_nonblocking(true)?;

        Ok(socket)
    }

    /// Update the list of allowed interfaces.
    fn update_interfaces(&self) {
        let mut new_interfaces = HashMap::new();

        // Get all network interfaces
        let interfaces = match NetworkInterface::show() {
            Ok(ifaces) => ifaces,
            Err(e) => {
                warn!("Failed to get network interfaces: {}", e);
                return;
            }
        };

        for iface in interfaces {
            if let Some(info) = MulticastInterface::select(iface, &self.config, &self.public_key) {
                debug!(name = %info.name, count = info.addrs.len(), "Discovered multicast interface");
                new_interfaces.insert(info.name.clone(), info);
            }
        }
        *self.interfaces.write() = new_interfaces;
    }

    /// Listen for multicast beacons.
    async fn listen_loop(self: Arc<Self>, socket: Arc<UdpSocket>, group_addr: SocketAddrV6) {
        let mut buf = [0u8; 2048];

        loop {
            // Join multicast groups on all interfaces that have listen enabled
            for (name, info) in self.interfaces.read().iter() {
                if info.listen {
                    // Join the multicast group on this interface
                    // Note: This is done on each iteration to handle interface changes
                    if let Err(e) = socket.join_multicast_v6(group_addr.ip(), info.index) {
                        trace!("Failed to join multicast on {}: {}", name, e);
                    }
                }
            }

            // Wait for incoming packets with timeout
            let recv_result =
                tokio::time::timeout(Duration::from_secs(1), socket.recv_from(&mut buf)).await;

            match recv_result {
                Ok(Ok((n, from))) => {
                    self.handle_beacon(&buf[..n], from);
                }
                Ok(Err(e)) => {
                    trace!("Receive error: {}", e);
                }
                Err(_) => {
                    // Timeout, continue
                }
            }
            self.update_interfaces();
        }
    }

    /// Handle a received multicast beacon.
    fn handle_beacon(&self, data: &[u8], from: SocketAddr) {
        let adv = match MulticastAdvertisement::from_bytes(data) {
            Ok(adv) => adv,
            Err(e) => {
                trace!("Failed to parse multicast beacon: {}", e);
                return;
            }
        };

        if !compatible(adv.major_version, adv.minor_version) {
            trace!(
                major = adv.major_version,
                minor = adv.minor_version,
                "Protocol version mismatch"
            );
            return;
        }

        // Check if this is our own beacon
        if adv.public_key == *self.public_key.as_bytes() {
            return;
        }

        // Get the interface this came from
        let from_v6 = match from {
            SocketAddr::V6(v6) => v6,
            _ => return,
        };

        let scope_id = from_v6.scope_id();
        let interfaces = self.interfaces.read();

        // Find the interface by scope_id
        let interface = interfaces
            .values()
            .find(|i| i.index == scope_id && i.listen);

        let interface = match interface {
            Some(i) => i,
            None => {
                trace!("Received beacon from unknown interface scope {}", scope_id);
                return;
            }
        };

        // Verify the password hash
        let expected_hash = peering_digest(&interface.password, &adv.public_key);
        if adv.hash != expected_hash {
            trace!("Password hash mismatch for peer");
            return;
        }

        // Create the peer address
        let peer_addr = SocketAddrV6::new(*from_v6.ip(), adv.port, 0, scope_id);

        // Parse public key
        let public_key = match PublicKey::from_bytes(&adv.public_key) {
            Ok(pk) => pk,
            Err(e) => {
                trace!("Invalid public key in beacon: {:?}", e);
                return;
            }
        };

        trace!(
            "Discovered peer via multicast: {} on {}",
            hex::encode(&adv.public_key[..8]),
            interface.name
        );

        // Emit the peer discovered event
        let event = PeerDiscoveredEvent {
            public_key,
            addr: SocketAddr::V6(peer_addr),
            interface: interface.name.clone(),
            priority: interface.priority,
            password: String::from_utf8_lossy(&interface.password).to_string(),
        };

        if let Err(e) = self.peer_tx.send(event) {
            trace!("Failed to send peer discovered event: {}", e);
        }
    }
}

impl Drop for Multicast {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_multicast_config() {
        let config = MulticastConfig::default();
        assert!(!config.interfaces.is_empty());
        assert_eq!(config.group_addr, "[ff02::114]:9001");
    }

    #[test]
    fn only_matching_version_scope_and_password_emit_discovery_events() {
        let (mc, mut events) = Multicast::new(PublicKey::default(), MulticastConfig::default());
        mc.interfaces.write().insert(
            "test0".into(),
            MulticastInterface {
                name: "test0".into(),
                index: 7,
                addrs: vec![],
                beacon: false,
                listen: true,
                port: 0,
                priority: 3,
                password: b"test".to_vec(),
                hash: vec![],
            },
        );
        let peer = PublicKey::from_bytes(
            &hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                .unwrap(),
        )
        .unwrap();
        let hash = hex::decode(concat!(
            "6e15700cdecca5b9288a158a5d19edd3ef21c38d5d6f59851f687ebe4731a314",
            "f1b6fd8bf25fdca62f1ff2309f57cde19622734a974c176a14c45f4a350b3178",
        ))
        .unwrap();
        let adv = MulticastAdvertisement::new(&peer, 8888, hash);
        let bytes = adv.to_bytes();
        assert_eq!(&bytes[..4], &[0, 0, 0, 5]);

        let send = |data: &[u8], scope| {
            let addr = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 9001, 0, scope);
            mc.handle_beacon(data, addr.into());
        };
        send(&bytes, 8);
        send(&bytes[..bytes.len() - 1], 7);
        for byte in [1, 3, 42] {
            let mut wrong = bytes.clone();
            wrong[byte] ^= 1;
            send(&wrong, 7);
        }
        assert!(events.try_recv().is_err());
        send(&bytes, 7);
        let event = events.try_recv().unwrap();
        assert_eq!(event.public_key, peer);
        assert_eq!(
            event.addr,
            SocketAddrV6::new(Ipv6Addr::LOCALHOST, 8888, 0, 7).into()
        );
        assert_eq!(event.priority, 3);
        assert_eq!(event.password, "test");
    }

    #[test]
    fn failed_start_is_retryable_and_disabled_config_remains_stopped() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let config = MulticastConfig {
                    group_addr: "invalid".into(),
                    ..Default::default()
                };
                let (mc, _) = Multicast::new(PublicKey::default(), config);
                let mc = Arc::new(mc);
                for _ in 0..2 {
                    assert!(matches!(
                        mc.clone().start().await,
                        Err(MulticastError::AddressResolve(_))
                    ));
                    assert!(!mc.is_running());
                }
                let (disabled, _) =
                    Multicast::new(PublicKey::default(), MulticastConfig::new(Vec::new()));
                let disabled = Arc::new(disabled);
                disabled.clone().start().await.unwrap();
                assert!(!disabled.is_running());
            });
    }

    #[test]
    fn rapid_restart_does_not_leave_old_tasks_running() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                // A never-matching interface and ephemeral port keep the test local.
                let config = MulticastConfig {
                    interfaces: vec![
                        crate::MulticastInterfaceConfig::new("a^", false, true).unwrap(),
                    ],
                    group_addr: "[ff02::114]:0".into(),
                };
                let (mc, _) = Multicast::new(PublicKey::default(), config);
                let mc = Arc::new(mc);
                for _ in 0..3 {
                    mc.clone().start().await.unwrap();
                    assert!(mc.is_running());
                    assert!(matches!(
                        mc.clone().start().await,
                        Err(MulticastError::AlreadyStarted)
                    ));
                    tokio::task::yield_now().await;
                    mc.stop();
                    mc.stop();
                    assert!(!mc.is_running());
                }
                tokio::task::yield_now().await;
                assert_eq!(Arc::strong_count(&mc), 1);
            });
    }
}
