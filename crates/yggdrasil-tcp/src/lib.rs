//! Async TCP listeners and streams over Yggdrasil, without TUN or host routes.
//!
//! Keep the [Network] alive for as long as its sockets should be usable. A
//! single worker drives every stream belonging to that identity. Closing the
//! network also wakes pending accepts, connects, reads and writes.

mod device;
mod listener;
mod stack;
mod stream;

use std::io;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;

pub use listener::TcpListener;
pub use stream::TcpStream;
pub use yggdrasil_node::{
    Address, Node, NodeConfig, NodeError, validate_listen_uri, validate_peer_uri,
};

use stack::Driver;

/// One embedded node and its userspace TCP stack.
pub struct Network {
    driver: Driver,
    node: Node,
}

impl Network {
    /// Set up the configured peering links. Connections and route discovery
    /// can still be in progress when this returns.
    pub async fn start(config: &NodeConfig) -> Result<Self, NodeError> {
        let (node, incoming) = Node::start(config).await?;
        let driver = Driver::start(node.address(), node.sender(), incoming);
        Ok(Self { driver, node })
    }

    pub fn node(&self) -> &Node {
        &self.node
    }

    pub fn address(&self) -> Ipv6Addr {
        self.node.address()
    }

    /// Bind only the node's own IPv6 address. Zero requests an ephemeral port.
    pub fn listen(&self, port: u16) -> io::Result<TcpListener> {
        TcpListener::bind(Arc::clone(&self.driver.shared), port)
    }

    /// Dial a Yggdrasil IPv6 node. No DNS resolution or host socket fallback.
    /// Dropping the connect future releases its pending socket.
    pub async fn connect(&self, peer: SocketAddr) -> io::Result<TcpStream> {
        let SocketAddr::V6(peer) = peer else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a Yggdrasil IPv6 address",
            ));
        };
        if !Address::from_bytes(peer.ip().octets()).is_valid()
            || peer.ip() == &self.address()
            || peer.port() == 0
            || peer.scope_id() != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected another Yggdrasil node and a nonzero port",
            ));
        }
        TcpStream::connect(Arc::clone(&self.driver.shared), peer).await
    }

    /// Close all sockets and wait for the local routing and TCP tasks to exit.
    pub async fn shutdown(self) {
        self.driver.shutdown().await;
        self.node.shutdown().await;
    }
}
