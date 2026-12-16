//! Own all background work for a single identity. Packet consumers can be
//! dropped independently (for example on a forwarding-only node).

use std::net::Ipv6Addr;
use std::sync::{Arc, Weak};

use parking_lot::RwLock;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use yggdrasil_link::{LinkError, Links, link::endpoint_for_log};
use yggdrasil_routing::Router;

use crate::{
    Core, CoreError, Ipv6Packet, NodeConfig, peers, routing::RoutingRuntime, validate_peer_uri,
};

/// A bounded, best-effort queue. Slow local consumers must never stall transit
/// traffic, route maintenance, or session handshakes.
pub type PacketReceiver = mpsc::Receiver<Vec<u8>>;
const RECEIVE_QUEUE: usize = 256;

/// A local IPv6 packet source can outlive the node without retaining it.
#[derive(Clone)]
pub struct PacketSender(Weak<RoutingRuntime>);

impl PacketSender {
    /// Submit a packet for routing. As with a TUN, delivery is best effort.
    pub fn send_ipv6(&self, packet: Ipv6Packet<'_>) {
        if let Some(routing) = self.0.upgrade() {
            routing.send_ipv6(packet);
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    #[error(transparent)]
    Core(#[from] CoreError),
    #[error(transparent)]
    Config(#[from] yggdrasil_config::ConfigError),
    #[error("failed to start peering: {0}")]
    Links(#[from] LinkError),
    #[error("invalid peer {endpoint}: {error}")]
    Peer { endpoint: String, error: LinkError },
    #[error("failed to listen on {endpoint}: {error}")]
    Listen { endpoint: String, error: LinkError },
}

/// The lifetime of a running node. Dropping this owner releases listeners,
/// stops retries and aborts routing tasks. Use [Node::shutdown] to await them.
pub struct Node {
    routing: Arc<RoutingRuntime>,
    links: Arc<Links>,
    tasks: JoinSet<()>,
}

impl Node {
    /// Bind configured listeners and retry outbound connections in the
    /// background. An invalid peer or a failed bind rolls back startup.
    pub async fn start(config: &NodeConfig) -> Result<(Self, PacketReceiver), NodeError> {
        Self::start_inner(config, false).await
    }

    /// The standalone daemon historically keeps serving other links when
    /// one configured endpoint is unavailable. Identity and allowlist errors
    /// still prevent all peering.
    pub async fn start_best_effort(
        config: &NodeConfig,
    ) -> Result<(Self, PacketReceiver), NodeError> {
        Self::start_inner(config, true).await
    }

    async fn start_inner(
        config: &NodeConfig,
        best_effort: bool,
    ) -> Result<(Self, PacketReceiver), NodeError> {
        let core = Arc::new(Core::new(config)?);
        let allowed = config.allowed_peer_keys()?;
        let (links, events) = Links::new(core.private_key().clone());
        links.set_allowed_keys(allowed);
        let mut node = Self {
            routing: Arc::new(RoutingRuntime::new(core)),
            links: Arc::new(links),
            tasks: JoinSet::new(),
        };
        node.core().start().await?;
        node.links.start().await?;
        let (incoming, packets) = mpsc::channel(RECEIVE_QUEUE);
        peers::run(
            &mut node.tasks,
            &node.links,
            events,
            node.routing.clone(),
            incoming,
        );
        for uri in &config.listen {
            match node.links.listen_uri(uri).await {
                Ok(port) => tracing::info!(uri = %endpoint_for_log(uri), port, "Listener started"),
                Err(error) if best_effort => {
                    tracing::warn!(uri = %endpoint_for_log(uri), %error, "Failed to start listener");
                }
                Err(error) => {
                    return Err(NodeError::Listen {
                        endpoint: endpoint_for_log(uri),
                        error,
                    });
                }
            }
        }
        let peers = config.peers.iter().map(|uri| ("", uri)).chain(
            config
                .interface_peers
                .iter()
                .flat_map(|(iface, peers)| peers.iter().map(move |uri| (iface.as_str(), uri))),
        );
        for (iface, uri) in peers {
            if !best_effort {
                validate_peer_uri(uri).map_err(|error| NodeError::Peer {
                    endpoint: endpoint_for_log(uri),
                    error,
                })?;
            }
            node.links
                .spawn_persistent_peer(uri.clone(), iface.to_owned());
        }
        Ok((node, packets))
    }

    pub fn address(&self) -> Ipv6Addr {
        Ipv6Addr::from(*self.core().address().as_bytes())
    }

    /// Obtain an independent handle for the transmitting half of the device.
    pub fn sender(&self) -> PacketSender {
        PacketSender(Arc::downgrade(&self.routing))
    }

    pub fn core(&self) -> &Arc<Core> {
        self.routing.core()
    }

    /// Live peering state, also used by discovery and administration.
    pub fn links(&self) -> &Arc<Links> {
        &self.links
    }

    /// Shared routing table for admin snapshots.
    pub fn router(&self) -> Arc<RwLock<Router>> {
        self.routing.router()
    }

    pub async fn shutdown(mut self) {
        self.links.stop();
        self.tasks.shutdown().await;
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        if self.links.is_running() {
            self.links.stop();
        }
        self.tasks.abort_all();
        let _ = self.core().stop_now();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::time::Duration;

    #[tokio::test]
    async fn shutdown_releases_the_node_while_packet_handles_still_exist() {
        let (node, mut incoming) = Node::start(&NodeConfig::generate()).await.unwrap();
        let sender = node.sender();
        let links = Arc::downgrade(node.links());
        let core = Arc::downgrade(node.core());
        node.shutdown().await;
        assert!(
            links.upgrade().is_none(),
            "event receiver retained its sender"
        );
        assert!(
            sender.0.upgrade().is_none(),
            "task or session retained routing"
        );
        assert!(core.upgrade().is_none(), "routing retained core");
        assert!(incoming.recv().await.is_none());
    }

    #[tokio::test]
    async fn dropping_the_node_stops_listening_and_closes_the_queue() {
        let cfg = NodeConfig {
            listen: vec!["tcp://127.0.0.1:0".into()],
            ..NodeConfig::generate()
        };
        let (node, mut packets) = Node::start(&cfg).await.unwrap();
        let addr = node.links().get_listeners()[0];
        let links = Arc::clone(node.links());
        drop(node);
        assert!(!links.is_running());
        TcpListener::bind(addr).expect("drop must release the listener");
        let result = tokio::time::timeout(Duration::from_secs(2), packets.recv()).await;
        assert!(matches!(result, Ok(None)));
    }

    #[tokio::test]
    async fn startup_errors_roll_back_listeners_without_logging_credentials() {
        let addr = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let mut config = NodeConfig {
            listen: vec![
                format!("tcp://{addr}"),
                "bad://localhost:1?password=secret".into(),
            ],
            ..NodeConfig::generate()
        };
        let error = Node::start(&config).await.err().unwrap();
        assert!(matches!(error, NodeError::Listen { .. }));
        assert!(!format!("{error:?} {error}").contains("secret"));
        TcpListener::bind(addr).expect("failed startup retained the first listener");

        config.listen.pop();
        config.peers = vec!["tcp://localhost:0?password=secret".into()];
        let error = Node::start(&config).await.err().unwrap();
        assert!(matches!(error, NodeError::Peer { .. }));
        assert!(!format!("{error:?} {error}").contains("secret"));
        TcpListener::bind(addr).expect("invalid peer retained the listener");
    }
}
