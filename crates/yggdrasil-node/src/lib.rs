//! A Yggdrasil node for an application that owns its own network stack.
//!
//! [Node::start] starts peering, encrypted sessions and routing. The caller
//! chooses what to do with the IPv6 packets. No admin socket, signal handler,
//! multicast discovery or operating system network device is started here.

mod core;
pub mod icmpv6;
mod ipv6;
pub mod nodeinfo;
mod peers;
pub mod proto;
mod routing;
mod runtime;
mod version;

pub use crate::core::{Core, CoreConfig, CoreError};
pub use ipv6::Ipv6Packet;
pub use runtime::{Node, NodeError, PacketReceiver, PacketSender};
pub use version::VERSION;
pub use yggdrasil_address::{Address, NETWORK_PREFIX, Subnet};
pub use yggdrasil_config::NodeConfig;
pub use yggdrasil_link::links::{validate_listen_uri, validate_peer_uri};
pub use yggdrasil_types::{PrivateKey, PublicKey};
