//! Check identity on the stream, then publish one connection under the
//! registry lock. Never hold a manager lock across the network handshake.
use std::net::SocketAddr;
use std::sync::{Arc, atomic::Ordering};
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncWrite};
use tracing::{debug, info};
use yggdrasil_types::{PrivateKey, PublicKey};

use super::server::TlsIdentity;
use super::{
    LinkConnection, LinkInfo, LinkMetrics, LinkState, LinkType, Links, PeerConnectedEvent,
    parse_link_uri_options,
};
use crate::LinkError;
use crate::handshake::{VersionMetadata, perform_handshake};
use crate::peer_handler::{PeerHandler, create_peer_channels};

pub(super) struct Peer<'a> {
    pub uri: &'a str,
    pub protocol: &'a str,
    pub remote: SocketAddr,
    pub local: SocketAddr,
    pub link_type: LinkType,
    pub outbound: bool,
    pub priority: u8,
    pub password: &'a [u8],
    pub pins: &'a [PublicKey],
}

pub(super) struct Pending<'a> {
    peer: Peer<'a>,
    identity: Arc<TlsIdentity>,
    key: Arc<PrivateKey>,
}

impl Pending<'_> {
    pub(super) async fn authenticate<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
    ) -> Result<VersionMetadata, LinkError> {
        let metadata = perform_handshake(stream, &self.key, self.peer.priority, self.peer.password)
            .await
            .map_err(|e| LinkError::Protocol(e.to_string()))?;
        let pins = self.peer.pins;
        if !pins.is_empty() && !pins.contains(&metadata.public_key) {
            return Err(LinkError::PinnedKey);
        }
        Ok(metadata)
    }
}

impl Links {
    /// Run the Yggdrasil handshake on a connected byte stream and track the peer.
    pub async fn adopt_stream<S>(
        &self,
        stream: S,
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
        // External streams may use an opaque label. Source binding happens before adoption.
        let _ = sintf;
        let options = parse_link_uri_options(&uri).unwrap_or_default();
        self.establish(
            stream,
            Peer {
                uri: &uri,
                protocol,
                remote: remote_addr,
                local: local_addr,
                link_type,
                priority,
                password,
                outbound,
                pins: &options.pinned_keys,
            },
        )
        .await
    }

    pub(super) async fn establish<S>(
        &self,
        mut stream: S,
        peer: Peer<'_>,
    ) -> Result<PublicKey, LinkError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let pending = self.prepare(peer)?;
        let remote = pending.authenticate(&mut stream).await?;
        self.publish(pending, remote, stream)
    }

    pub(super) fn prepare<'a>(&self, peer: Peer<'a>) -> Result<Pending<'a>, LinkError> {
        let identity = self.identity()?;
        if self
            .links
            .read()
            .get(peer.uri)
            .is_some_and(|state| state.conn.is_some())
        {
            return Err(LinkError::Protocol("already connected".into()));
        }
        Ok(Pending {
            peer,
            identity,
            key: Arc::clone(&self.private_key),
        })
    }

    pub(super) fn publish<S>(
        &self,
        pending: Pending<'_>,
        metadata: VersionMetadata,
        stream: S,
    ) -> Result<PublicKey, LinkError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let peer = pending.peer;
        let key = metadata.public_key;
        let priority = peer.priority.max(metadata.priority);
        let ipv6_addr = yggdrasil_address::addr_for_key(&key)
            .map(|a| a.to_string())
            .unwrap_or_default();
        let server = self.server.read();
        if !server
            .as_ref()
            .is_some_and(|s| Arc::ptr_eq(&s.identity, &pending.identity))
        {
            return Err(LinkError::Protocol("not started".into()));
        }

        let allowed = self.allowed_keys.read();
        if !allowed.is_empty() && !allowed.contains(&key) {
            return Err(LinkError::Protocol(format!(
                "public key {} not in allowed list",
                hex::encode(key.as_bytes())
            )));
        }

        // The initial availability check only avoids needless work. The result
        // can change while authenticating, including on another transport.
        let mut links = self.links.write();
        if links
            .get(peer.uri)
            .is_some_and(|state| state.conn.is_some())
        {
            return Err(LinkError::Protocol("already connected".into()));
        }
        if links.values().any(|state| state.active_for(&key)) {
            return Err(LinkError::Protocol(
                "duplicate connection already active".into(),
            ));
        }

        let peer_port = self.allocate_peer_port();
        let info = LinkInfo {
            uri: peer.uri.to_owned(),
            remote_key: key,
            remote_addr_v6: ipv6_addr.clone(),
            remote_addr: peer.remote,
            local_addr: peer.local,
            peer_port,
            link_type: peer.link_type,
            protocol: peer.protocol.to_owned(),
            outbound: peer.outbound,
            priority,
            established: Instant::now(),
            last_error: None,
            last_error_time: None,
        };
        let (outgoing_tx, outgoing_rx, peer_event_tx, event_rx) = create_peer_channels();
        let metrics = Arc::new(LinkMetrics::new());
        let handler = PeerHandler::new(
            stream,
            (*pending.key).clone(),
            key,
            peer_port,
            outgoing_rx,
            peer_event_tx,
        )
        .with_metrics(Arc::clone(&metrics));
        let status = Arc::clone(&metrics);
        let task = tokio::spawn(async move {
            if let Err(e) = handler.run().await {
                debug!(error = ?e, "Peer handler finished with error");
            }
            status.alive.store(false, Ordering::SeqCst);
        });
        links.insert(
            peer.uri.to_owned(),
            LinkState {
                uri: peer.uri.to_owned(),
                link_type: peer.link_type,
                protocol: peer.protocol.to_owned(),
                conn: Some(LinkConnection {
                    info,
                    metrics,
                    task,
                }),
                last_error: None,
                last_error_time: None,
            },
        );
        let _ = self.event_tx.send(PeerConnectedEvent {
            public_key: key,
            ipv6_addr: ipv6_addr.clone(),
            remote_addr: peer.remote,
            local_addr: peer.local,
            priority,
            outbound: peer.outbound,
            peer_port,
            outgoing_tx,
            event_rx,
        });
        drop(links);
        drop(allowed);
        drop(server);
        info!(peer = %hex::encode(&key.as_bytes()[..8]), addr = %ipv6_addr,
            source = %peer.local, peer_port, protocol = peer.protocol, outbound = peer.outbound, "Connected");
        Ok(key)
    }
}
