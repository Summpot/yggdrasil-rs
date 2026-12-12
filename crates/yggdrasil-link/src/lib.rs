//! Link layer for the Yggdrasil network.
//!
//! This crate provides link layer abstractions for various transport protocols.

mod framed;
pub mod handshake;
mod interface;
pub mod link;
pub mod links;
mod metrics;
pub mod peer_handler;
pub mod quic;
pub mod socks;
pub mod stream;
pub mod tcp;
pub mod tls;
#[cfg(unix)]
pub mod unix;
pub mod websocket;

pub use handshake::{HandshakeError, VersionMetadata, perform_handshake};
pub use link::{Link, LinkConfig, LinkError, LinkInfo as BasicLinkInfo};
pub use links::{
    apply_source_interface, parse_link_uri_options, source_interface_bind_needed, LinkInfo,
    LinkSummary, LinkType, LinkUriOptions, Links, LinksListenerFactory, PeerConnectedEvent,
    MINIMUM_BACKOFF,
};
pub use peer_handler::{OutgoingPacket, PeerEvent, PeerHandler, create_peer_channels};
pub use quic::{QuicConfig, QuicLink, create_client_endpoint, create_server_endpoint};
pub use socks::{parse_socks_uri, socks5_connect, socks5_dial, SocksTarget};
pub use stream::{QuicBiStream, WsByteStream};
pub use tcp::TcpLink;
pub use tls::{TlsClientLink, TlsServerLink, create_insecure_client_config, create_server_config};
#[cfg(unix)]
pub use unix::UnixLink;
pub use websocket::WebSocketLink;
