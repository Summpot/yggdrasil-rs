//! Transport-specific setup for a single outbound attempt. Admission receives
//! the original identity and prevalidated options on every transport.
use std::net::SocketAddr;
#[cfg(unix)]
use std::time::Duration;

use tokio::net::TcpStream;
use yggdrasil_multicast::PeerDiscoveredEvent;
use yggdrasil_types::PublicKey;

use super::admission::{Admission, Peer, background_setup};
use super::{LinkType, Links, PeerUri};
use crate::LinkError;
use crate::interface::dial_tcp_on;
use crate::quic::create_client_endpoint_on;
use crate::socks::{parse_socks_url, socks5_dial_on};
use crate::stream::QuicBiStream;
use crate::tls::create_insecure_client_config;
use crate::websocket::connect_ygg_websocket;

impl Links {
    /// Connect to a peer at the given address.
    pub async fn connect(
        &self,
        addr: SocketAddr,
        sintf: &str,
        link_type: LinkType,
        priority: u8,
        password: &[u8],
    ) -> Result<PublicKey, LinkError> {
        self.connect_tls(addr, sintf, link_type, priority, password, &[])
            .await
    }

    /// Require the TLS peer to authenticate the same node key that was
    /// advertised. Preserve the IPv6 scope and the original admin URI.
    pub async fn connect_discovered(
        &self,
        event: &PeerDiscoveredEvent,
    ) -> Result<PublicKey, LinkError> {
        background_setup(self.connect_tls(
            event.addr,
            "",
            LinkType::Ephemeral,
            event.priority,
            event.password.as_bytes(),
            std::slice::from_ref(&event.public_key),
        ))
        .await
    }

    async fn connect_tls(
        &self,
        addr: SocketAddr,
        sintf: &str,
        link_type: LinkType,
        priority: u8,
        password: &[u8],
        pins: &[PublicKey],
    ) -> Result<PublicKey, LinkError> {
        let admission = self.admission()?;
        let (tcp, remote, local) = dial_tcp_on(addr, sintf).await?;
        let stream = wrap_client_tls(tcp, None).await?;
        admission
            .establish(
                stream,
                Peer {
                    uri: &format!("tls://{addr}"),
                    protocol: "tls",
                    remote,
                    local,
                    link_type,
                    priority,
                    password,
                    outbound: true,
                    pins,
                    retry: None,
                },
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
        let mut endpoint = PeerUri::parse(uri)?;
        endpoint.apply_defaults(priority, password);
        self.admission()?
            .dial(&endpoint, sintf, link_type, None)
            .await
    }
}

impl Admission<'_> {
    pub(super) async fn dial(
        &self,
        endpoint: &PeerUri,
        sintf: &str,
        link_type: LinkType,
        retry: Option<tokio::task::Id>,
    ) -> Result<PublicKey, LinkError> {
        let protocol = endpoint.scheme()?;
        let options = &endpoint.options;
        let sni = options.tls_sni.as_deref();
        let peer = |remote, local| Peer {
            uri: &endpoint.raw,
            protocol,
            remote,
            local,
            link_type,
            outbound: true,
            priority: options.priority,
            password: &options.password,
            pins: &options.pinned_keys,
            retry,
        };
        match protocol {
            "tcp" | "tls" | "socks" | "sockstls" => {
                let (tcp, remote, local) = if matches!(protocol, "socks" | "sockstls") {
                    dial_proxy(endpoint, sintf).await?
                } else {
                    dial_tcp_on(endpoint.resolve().await?, sintf).await?
                };
                let peer = peer(remote, local);
                if matches!(protocol, "tls" | "sockstls") {
                    self.establish(wrap_client_tls(tcp, sni).await?, peer).await
                } else {
                    self.establish(tcp, peer).await
                }
            }
            "ws" | "wss" => {
                let (tcp, remote, local) = dial_tcp_on(endpoint.resolve().await?, sintf).await?;
                let peer = peer(remote, local);
                let origin = options.origin.as_deref();
                if protocol == "wss" {
                    // Preserve the WSS default server name.
                    let tls = wrap_client_tls(tcp, None).await?;
                    let stream = connect_ygg_websocket(tls, &endpoint.raw, origin).await?;
                    self.establish(stream, peer).await
                } else {
                    let stream = connect_ygg_websocket(tcp, &endpoint.raw, origin).await?;
                    self.establish(stream, peer).await
                }
            }
            "quic" => {
                let (stream, remote, local) =
                    dial_quic(endpoint.resolve().await?, sintf, sni).await?;
                self.establish(stream, peer(remote, local)).await
            }
            #[cfg(unix)]
            "unix" => {
                let path = endpoint.unix_path()?;
                let stream = tokio::time::timeout(
                    Duration::from_secs(5),
                    tokio::net::UnixStream::connect(path),
                )
                .await
                .map_err(|_| LinkError::Timeout)?
                .map_err(LinkError::Io)?;
                let addr = super::unix_placeholder_addr();
                self.establish(stream, peer(addr, addr)).await
            }
            _ => Err(LinkError::Protocol(format!(
                "unsupported protocol: {protocol}"
            ))),
        }
    }
}

async fn dial_proxy(
    endpoint: &PeerUri,
    sintf: &str,
) -> Result<(TcpStream, SocketAddr, SocketAddr), LinkError> {
    let target = parse_socks_url(&endpoint.url)?;
    let stream = socks5_dial_on(&target, sintf).await?;
    let remote_addr = stream.peer_addr().unwrap_or(target.proxy);
    let local_addr = stream
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    Ok((stream, remote_addr, local_addr))
}

async fn dial_quic(
    addr: SocketAddr,
    sintf: &str,
    sni: Option<&str>,
) -> Result<(QuicBiStream, SocketAddr, SocketAddr), LinkError> {
    let bind = if addr.is_ipv6() {
        SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0, 0, 0, 0], 0))
    };
    let endpoint = create_client_endpoint_on(bind, sintf)?;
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
    Ok((stream, remote_addr, local_addr))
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
