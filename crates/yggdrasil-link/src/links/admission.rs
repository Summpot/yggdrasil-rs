//! Check identity on the stream, then publish one connection under the
//! registry lock. Never hold a manager lock across the network handshake.
use std::net::SocketAddr;
use std::sync::{Arc, Weak, atomic::Ordering};
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncWrite};
use tracing::{debug, info};
use yggdrasil_types::{PeerPort, PublicKey};

use super::server::TlsIdentity;
use super::uri::stream_pins;
use super::{
    LinkConnection, LinkInfo, LinkMetrics, LinkState, LinkType, Links, PeerConnectedEvent,
};
use crate::LinkError;
use crate::handshake::{VersionMetadata, perform_handshake};
use crate::peer_handler::{PeerHandler, create_peer_channels};

/// Bound the whole background attempt, including DNS, proxy negotiation,
/// transport security and peer authentication. Caller-owned streams retain
/// their own deadlines. Published connections have a separate lifetime.
pub(super) async fn background_setup<T>(
    attempt: impl Future<Output = Result<T, LinkError>>,
) -> Result<T, LinkError> {
    tokio::time::timeout(crate::LinkConfig::default().timeout, attempt)
        .await
        .map_err(|_| LinkError::Timeout)?
}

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
    pub retry: Option<tokio::task::Id>,
}

/// One attempt or listener belongs to the startup that initiated it.
/// Background I/O must not keep the manager (and its own task) alive.
pub(super) struct Admission<'a> {
    owner: Owner<'a>,
    listener: Option<tokio::task::Id>,
    pub(super) identity: Arc<TlsIdentity>,
}

enum Owner<'a> {
    Caller(&'a Links),
    Task(Weak<Links>),
}

impl Admission<'_> {
    pub(super) fn for_listener(mut self, listener: tokio::task::Id) -> Self {
        self.listener = Some(listener);
        self
    }

    /// Only synchronous work can borrow the registry. Check the generation
    /// under the same read lock used to exclude stop during publication.
    fn current<T>(&self, run: impl FnOnce(&Links) -> Result<T, LinkError>) -> Result<T, LinkError> {
        let owner;
        let links = match &self.owner {
            Owner::Caller(links) => *links,
            Owner::Task(weak) => {
                owner = weak.upgrade().ok_or(LinkError::Closed)?;
                &owner
            }
        };
        let server = links.server.read();
        let live = server
            .as_ref()
            .filter(|s| Arc::ptr_eq(&s.identity, &self.identity))
            .ok_or_else(|| LinkError::Protocol("not started".into()))?;
        if self.listener.is_some_and(|id| !live.owns_listener(id)) {
            return Err(LinkError::Closed);
        }
        run(links)
    }

    pub(super) async fn establish<S>(
        &self,
        mut stream: S,
        peer: Peer<'_>,
    ) -> Result<PublicKey, LinkError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // Reject known duplicates before doing I/O. Publication must check
        // again because another connection may win during the handshake.
        let key = self.current(|links| {
            if links
                .links
                .read()
                .get(peer.uri)
                .is_some_and(|state| state.conn.is_some())
            {
                return Err(LinkError::Protocol("already connected".into()));
            }
            Ok(Arc::clone(&links.private_key))
        })?;
        let metadata = perform_handshake(&mut stream, &key, peer.priority, peer.password)
            .await
            .map_err(|e| LinkError::Protocol(e.to_string()))?;
        let remote = metadata.public_key;
        if !peer.pins.is_empty() && !peer.pins.contains(&remote) {
            return Err(LinkError::PinnedKey);
        }
        let (peer_port, ipv6_addr) =
            self.current(|links| links.publish(&peer, metadata, stream))?;
        info!(peer = %hex::encode(&remote.as_bytes()[..8]), addr = %ipv6_addr,
            source = %peer.local, peer_port, protocol = peer.protocol, outbound = peer.outbound, "Connected");
        Ok(remote)
    }
}

impl Links {
    pub(super) fn admission(&self) -> Result<Admission<'_>, LinkError> {
        Ok(Admission {
            owner: Owner::Caller(self),
            identity: self.identity()?,
            listener: None,
        })
    }

    pub(super) fn task_admission(self: &Arc<Self>) -> Result<Admission<'static>, LinkError> {
        Ok(Admission {
            owner: Owner::Task(Arc::downgrade(self)),
            identity: self.identity()?,
            listener: None,
        })
    }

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
        let pins = stream_pins(&uri)?;
        self.admission()?
            .establish(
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
                    pins: &pins,
                    retry: None,
                },
            )
            .await
    }

    fn publish<S>(
        &self,
        peer: &Peer<'_>,
        metadata: VersionMetadata,
        stream: S,
    ) -> Result<(PeerPort, String), LinkError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let key = metadata.public_key;
        let priority = peer.priority.max(metadata.priority);
        let ipv6_addr = yggdrasil_address::addr_for_key(&key)
            .map(|a| a.to_string())
            .unwrap_or_default();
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
        // Aborting a task is asynchronous. An old dial must not publish
        // after a removal, even if the same URI has already been re-added.
        if let Some(id) = peer.retry {
            if !links
                .get(peer.uri)
                .is_some_and(|state| state.owns_retry(id))
            {
                return Err(LinkError::Closed);
            }
        }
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
            (*self.private_key).clone(),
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
        let state = links
            .entry(peer.uri.to_owned())
            .or_insert_with(|| LinkState::new(peer.link_type, peer.protocol));
        state.link_type = if state.retries.is_empty() {
            peer.link_type
        } else {
            LinkType::Persistent
        };
        state.protocol.clone_from(&info.protocol);
        state.conn = Some(LinkConnection {
            info,
            metrics,
            task,
        });
        state.last_error = None;
        state.last_error_time = None;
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
        Ok((peer_port, ipv6_addr))
    }
}
