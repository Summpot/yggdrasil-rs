//! Transport setup ends at the same authenticated stream boundary for all
//! listeners. Pending handshakes belong to their accept loop. Established
//! peers have a separate lifetime.
use std::net::SocketAddr;
use std::sync::Arc;

use futures::StreamExt;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use super::admission::{Admission, Peer, background_setup};
use super::server::{Binding, ListenerName};
use super::{LinkType, Links, PeerUri};
use crate::LinkError;
use crate::quic::{accept_stream, create_server_endpoint};
use crate::stream::QuicBiStream;
use crate::websocket::accept_ygg_websocket_or_health;
use yggdrasil_types::PublicKey;

struct Incoming {
    admission: Admission<'static>,
    protocol: String,
    priority: u8,
    password: Vec<u8>,
    pins: Vec<PublicKey>,
}

impl Links {
    /// Start a TLS listener on the given address. Returns the bound port.
    pub async fn listen(
        self: &Arc<Self>,
        addr: SocketAddr,
        sintf: &str,
        password: &[u8],
    ) -> Result<u16, LinkError> {
        self.listen_tls(addr, ListenerName::direct(sintf), password)
            .await
    }

    pub(super) async fn listen_tls(
        self: &Arc<Self>,
        addr: SocketAddr,
        name: ListenerName,
        password: &[u8],
    ) -> Result<u16, LinkError> {
        self.listen_tcp(
            self.task_admission()?,
            addr,
            name,
            "tls".into(),
            0,
            password.to_vec(),
        )
        .await
    }

    /// Validate options before binding. The original URI is an alias for the bound socket.
    pub async fn listen_uri(self: &Arc<Self>, uri: &str) -> Result<u16, LinkError> {
        let endpoint = PeerUri::parse(uri)?;
        let protocol = endpoint.scheme()?.to_ascii_lowercase();
        match protocol.as_str() {
            "tcp" | "tls" | "ws" | "wss" => {
                let admission = self.task_admission()?;
                let addr = endpoint.resolve().await?;
                // TLS listeners have always advertised zero, including multicast.
                let priority = if protocol == "tls" {
                    0
                } else {
                    endpoint.options.priority
                };
                self.listen_tcp(
                    admission,
                    addr,
                    ListenerName::direct(uri),
                    protocol,
                    priority,
                    endpoint.options.password,
                )
                .await
            }
            "quic" => self.listen_quic(endpoint).await,
            #[cfg(unix)]
            "unix" => self.listen_unix(endpoint),
            "socks" | "sockstls" => Err(LinkError::Protocol("SOCKS listener not supported".into())),
            other => Err(LinkError::Protocol(format!(
                "unsupported protocol: {other}"
            ))),
        }
    }

    async fn listen_tcp(
        self: &Arc<Self>,
        admission: Admission<'static>,
        addr: SocketAddr,
        name: ListenerName,
        protocol: String,
        priority: u8,
        password: Vec<u8>,
    ) -> Result<u16, LinkError> {
        let acceptor =
            matches!(protocol.as_str(), "tls" | "wss").then(|| admission.identity.acceptor.clone());
        let listener = TcpListener::bind(addr).await?;
        let local = listener.local_addr()?;
        let bound = format!("{protocol}://{local}");
        let (binding, mut connections) =
            Binding::stream(Some(local), listener, TcpListener::poll_accept);
        self.register_listener(
            admission,
            binding,
            name,
            &[&bound, &local.to_string()],
            move |admission| async move {
                let incoming = Arc::new(Incoming {
                    admission,
                    protocol,
                    priority,
                    password,
                    pins: Vec::new(),
                });
                let mut pending = JoinSet::new();
                while let Some(result) = connections.next().await {
                    let (stream, remote) = match result {
                        Ok(pair) => pair,
                        Err(e) => {
                            warn!(error = %e, protocol = %incoming.protocol, "Accept error");
                            break;
                        }
                    };
                    let incoming = Arc::clone(&incoming);
                    let acceptor = acceptor.clone();
                    spawn_handshake(&mut pending, async move {
                        incoming.accept_tcp(stream, remote, acceptor).await
                    });
                }
            },
        )?;
        info!(addr = %bound, "Listener started");
        Ok(local.port())
    }

    async fn listen_quic(self: &Arc<Self>, uri: PeerUri) -> Result<u16, LinkError> {
        let admission = self.task_admission()?;
        let addr = uri.resolve().await?;
        let endpoint = create_server_endpoint(
            addr,
            admission.identity.cert.clone(),
            admission.identity.key.clone_key(),
        )?;
        let local = endpoint.local_addr()?;
        self.register_listener(
            admission,
            Binding::quic(local),
            ListenerName::direct(&uri.raw),
            &[&format!("quic://{local}"), &local.to_string()],
            move |admission| async move {
                let incoming = Arc::new(Incoming {
                    admission,
                    protocol: "quic".into(),
                    priority: uri.options.priority,
                    password: uri.options.password,
                    pins: Vec::new(),
                });
                let mut pending = JoinSet::new();
                while let Some(connecting) = endpoint.accept().await {
                    let incoming = Arc::clone(&incoming);
                    spawn_handshake(&mut pending, async move {
                        let conn = connecting
                            .await
                            .map_err(|e| LinkError::Protocol(format!("QUIC accept failed: {e}")))?;
                        let remote = conn.remote_address();
                        let (send, recv) = accept_stream(&conn).await?;
                        let stream = QuicBiStream::new(send, recv, conn, None);
                        incoming
                            .adopt(stream, format!("quic://{remote}"), remote, local)
                            .await
                    });
                }
            },
        )?;
        info!(addr = %local, "QUIC listener started");
        Ok(local.port())
    }

    #[cfg(unix)]
    fn listen_unix(self: &Arc<Self>, uri: PeerUri) -> Result<u16, LinkError> {
        let admission = self.task_admission()?;
        let path = uri.unix_path()?.to_owned();
        let listener = crate::unix::bind_listener(std::path::Path::new(&path))?;
        let (binding, mut connections) =
            Binding::stream(None, listener, tokio::net::UnixListener::poll_accept);
        let original = uri.raw.clone();
        self.register_listener(
            admission,
            binding,
            ListenerName::direct(&uri.raw),
            &[&path],
            move |admission| async move {
                let incoming = Arc::new(Incoming {
                    admission,
                    protocol: "unix".into(),
                    priority: uri.options.priority,
                    password: uri.options.password,
                    pins: uri.options.pinned_keys,
                });
                let mut pending = JoinSet::new();
                while let Some(result) = connections.next().await {
                    let (stream, _) = match result {
                        Ok(pair) => pair,
                        Err(e) => {
                            warn!(error = %e, "Unix accept error");
                            break;
                        }
                    };
                    let incoming = Arc::clone(&incoming);
                    let uri = original.clone();
                    spawn_handshake(&mut pending, async move {
                        let addr = super::unix_placeholder_addr();
                        incoming.adopt(stream, uri, addr, addr).await
                    });
                }
            },
        )?;
        info!(path, "Unix listener started");
        Ok(0)
    }
}

impl Incoming {
    async fn accept_tcp(
        &self,
        stream: TcpStream,
        remote: SocketAddr,
        acceptor: Option<TlsAcceptor>,
    ) -> Result<(), LinkError> {
        let local = stream.local_addr()?;
        if let Some(acceptor) = acceptor {
            let tls = acceptor
                .accept(stream)
                .await
                .map_err(|e| LinkError::Tls(e.to_string()))?;
            self.accept_transport(tls, remote, local).await
        } else {
            self.accept_transport(stream, remote, local).await
        }
    }

    async fn accept_transport<S>(
        &self,
        stream: S,
        remote: SocketAddr,
        local: SocketAddr,
    ) -> Result<(), LinkError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let uri = format!("{}://{remote}", self.protocol);
        if matches!(self.protocol.as_str(), "ws" | "wss") {
            let Some(ws) = accept_ygg_websocket_or_health(stream).await? else {
                return Ok(());
            };
            self.adopt(ws, uri, remote, local).await
        } else {
            self.adopt(stream, uri, remote, local).await
        }
    }

    async fn adopt<S>(
        &self,
        stream: S,
        uri: String,
        remote: SocketAddr,
        local: SocketAddr,
    ) -> Result<(), LinkError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.admission
            .establish(
                stream,
                Peer {
                    uri: &uri,
                    protocol: &self.protocol,
                    remote,
                    local,
                    link_type: LinkType::Incoming,
                    priority: self.priority,
                    password: &self.password,
                    pins: &self.pins,
                    retry: None,
                    outbound: false,
                },
            )
            .await?;
        Ok(())
    }
}

fn spawn_handshake(
    pending: &mut JoinSet<()>,
    task: impl Future<Output = Result<(), LinkError>> + Send + 'static,
) {
    while pending.try_join_next().is_some() {}
    pending.spawn(async move {
        if let Err(error) = background_setup(task).await {
            debug!(%error, "Incoming connection failed");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::VersionMetadata;
    use tokio::io::{AsyncWriteExt, duplex};
    use yggdrasil_types::PrivateKey;

    #[tokio::test]
    async fn retired_listener_cannot_publish_a_ready_handshake() {
        let (links, mut events) = Links::new(PrivateKey::generate());
        let links = Arc::new(links);
        links.start().await.unwrap();
        let admission = links.task_admission().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let manager = Arc::clone(&links);
        links
            .register_listener(
                admission,
                Binding::default(),
                ListenerName::direct("retiring"),
                &[],
                move |admission| async move {
                    let incoming = Incoming {
                        admission,
                        protocol: "tcp".into(),
                        priority: 0,
                        password: Vec::new(),
                        pins: Vec::new(),
                    };
                    let (local, mut remote) = duplex(4096);
                    let addr = "127.0.0.1:1".parse().unwrap();
                    let mut attempt = Box::pin(incoming.adopt(local, "test".into(), addr, addr));
                    assert!(futures::poll!(&mut attempt).is_pending());

                    // Aborting the listener cannot preempt a poll already in progress.
                    // The reply is immediately readable before the next task yield.
                    assert!(manager.stop_listener("retiring"));
                    let key = PrivateKey::generate();
                    let response = VersionMetadata::with_key(key.public_key(), 0)
                        .encode(&key, &[])
                        .unwrap();
                    remote.write_all(&response).await.unwrap();
                    tx.send(attempt.await).unwrap();
                },
            )
            .unwrap();
        assert!(
            rx.await.unwrap().is_err(),
            "retired listener registered a peer"
        );
        assert!(events.try_recv().is_err());
        assert!(links.is_running());
        assert_eq!(links.connection_count(), 0);
    }
}
