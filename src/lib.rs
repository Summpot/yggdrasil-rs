//! Yggdrasil node, CLI administration and daemon integration.
//!
//! Applications that only exchange packets can depend on `yggdrasil-node` directly.

pub mod admin;
pub mod admin_server;

pub use admin_server::{AdminServer, AdminServerError, MulticastInterfaceState};
pub use yggdrasil_node::{
    Address, Core, CoreConfig, CoreError, Ipv6Packet, Node, NodeConfig, NodeError, PacketReceiver,
    PacketSender, PrivateKey, PublicKey, Subnet, VERSION, icmpv6, nodeinfo, proto,
};
