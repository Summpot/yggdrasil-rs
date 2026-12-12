//! WebSocket link implementation.
//!
//! Supports both plain WebSocket (ws://) and WebSocket Secure (wss://) protocols.
//! This provides firewall-friendly connections and browser compatibility.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use async_trait::async_trait;
use futures::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async, tungstenite::Message};
use yggdrasil_types::PublicKey;

use crate::link::{Link, LinkConfig, LinkError, LinkInfo, PASSWORD};

mod server;
pub use server::{PrefixedStream, accept_ygg_websocket, accept_ygg_websocket_or_health};

const SUBPROTOCOL: &str = "ygg-ws";

/// A WebSocket link (ws:// or wss://).
pub struct WebSocketLink {
    info: LinkInfo,
    ws_stream: Mutex<WebSocketStream<MaybeTlsStream<TcpStream>>>,
    connected: AtomicBool,
}

impl WebSocketLink {
    /// Connect to a WebSocket server.
    pub async fn connect(
        uri: &str,
        remote_key: PublicKey,
        _config: LinkConfig,
    ) -> Result<Self, LinkError> {
        // The original standalone adapter takes the first origin override.
        let origin = url::Url::parse(uri).ok().and_then(|parsed| {
            parsed
                .query_pairs()
                .find(|(k, _)| k == "origin")
                .map(|(_, v)| v.into_owned())
        });
        let request = client_request(uri, origin.as_deref())?;
        let (ws_stream, _response) = connect_async(request)
            .await
            .map_err(|e| LinkError::Protocol(format!("WebSocket connection failed: {}", e)))?;

        // Get connection information
        let stream = ws_stream.get_ref();
        let (remote_addr, local_addr) = match stream {
            MaybeTlsStream::Plain(tcp) => (tcp.peer_addr()?, tcp.local_addr()?),
            MaybeTlsStream::NativeTls(tls) => {
                let tcp = tls.get_ref().get_ref().get_ref();
                (tcp.peer_addr()?, tcp.local_addr()?)
            }
            _ => return Err(LinkError::Protocol("unsupported TLS backend".to_string())),
        };

        let link_type = if uri.starts_with("wss://") {
            "wss"
        } else {
            "ws"
        };

        Ok(Self {
            info: LinkInfo {
                remote_key,
                remote_addr,
                local_addr,
                link_type: link_type.to_string(),
                outbound: true,
                established: Instant::now(),
            },
            ws_stream: Mutex::new(ws_stream),
            connected: AtomicBool::new(true),
        })
    }

    /// Create from an accepted WebSocket connection (for server side).
    pub fn from_accepted(
        ws_stream: WebSocketStream<MaybeTlsStream<TcpStream>>,
        remote_key: PublicKey,
        remote_addr: SocketAddr,
        local_addr: SocketAddr,
        is_secure: bool,
        _config: LinkConfig,
    ) -> Self {
        let link_type = if is_secure { "wss" } else { "ws" };

        Self {
            info: LinkInfo {
                remote_key,
                remote_addr,
                local_addr,
                link_type: link_type.to_string(),
                outbound: false,
                established: Instant::now(),
            },
            ws_stream: Mutex::new(ws_stream),
            connected: AtomicBool::new(true),
        }
    }
}

#[async_trait]
impl Link for WebSocketLink {
    fn info(&self) -> &LinkInfo {
        &self.info
    }

    fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Relaxed)
    }

    async fn recv(&self) -> Result<Vec<u8>, LinkError> {
        let mut ws_stream = self.ws_stream.lock().await;

        loop {
            match ws_stream.next().await {
                Some(Ok(Message::Binary(data))) => {
                    // data is already Bytes, convert to Vec<u8>
                    return Ok(data.into());
                }
                Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => {
                    // Automatically handled by tungstenite, continue reading
                    continue;
                }
                Some(Ok(Message::Close(_))) => {
                    self.connected.store(false, Ordering::Relaxed);
                    return Err(LinkError::Closed);
                }
                Some(Ok(_)) => {
                    // Ignore text and other message types, yggdrasil only uses binary
                    tracing::trace!("Ignoring non-binary WebSocket message");
                    continue;
                }
                Some(Err(e)) => {
                    self.connected.store(false, Ordering::Relaxed);
                    return Err(LinkError::Protocol(format!("WebSocket error: {}", e)));
                }
                None => {
                    self.connected.store(false, Ordering::Relaxed);
                    return Err(LinkError::Closed);
                }
            }
        }
    }

    async fn send(&self, data: &[u8]) -> Result<(), LinkError> {
        let mut ws_stream = self.ws_stream.lock().await;
        // Convert slice to Bytes for WebSocket Message
        let bytes = bytes::Bytes::copy_from_slice(data);
        ws_stream.send(Message::Binary(bytes)).await.map_err(|e| {
            self.connected.store(false, Ordering::Relaxed);
            LinkError::Protocol(format!("WebSocket write failed: {}", e))
        })?;

        Ok(())
    }

    async fn close(&self) -> Result<(), LinkError> {
        self.connected.store(false, Ordering::Relaxed);
        let mut ws_stream = self.ws_stream.lock().await;
        ws_stream
            .close(None)
            .await
            .map_err(|e| LinkError::Protocol(format!("WebSocket close failed: {}", e)))?;
        Ok(())
    }
}

/// Only the node handshake consumes the peering password. HTTP proxies
/// may rely on the exact escaping and order of other query parameters.
fn websocket_uri(uri: &str) -> String {
    let raw = uri.split('#').next().unwrap_or_default();
    let (base, query) = raw.split_once('?').unwrap_or((raw, ""));
    let mut target = base.to_owned();
    if base
        .split_once("://")
        .is_some_and(|(_, rest)| !rest.contains('/'))
    {
        target.push('/');
    }
    if query.is_empty() {
        return target;
    }
    let mut separator = '?';
    for pair in query.split('&') {
        let secret = url::form_urlencoded::parse(pair.as_bytes())
            .next()
            .is_some_and(|(key, _)| key == PASSWORD);
        if !secret {
            target.push(separator);
            target.push_str(pair);
            separator = '&';
        }
    }
    target
}

fn client_request(uri: &str, origin: Option<&str>) -> Result<http::Request<()>, LinkError> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    let handshake_uri = websocket_uri(uri);
    let mut request = handshake_uri
        .into_client_request()
        .map_err(|e| LinkError::Protocol(format!("failed to build WebSocket request: {e}")))?;
    request.headers_mut().insert(
        http::header::SEC_WEBSOCKET_PROTOCOL,
        http::HeaderValue::from_static(SUBPROTOCOL),
    );
    if let Some(origin) = origin {
        let value = http::HeaderValue::from_str(origin)
            .map_err(|e| LinkError::Protocol(format!("invalid Origin header: {e}")))?;
        request.headers_mut().insert("Origin", value);
    }

    Ok(request)
}

/// Client handshake over an existing byte stream (TCP or TLS).
pub async fn connect_ygg_websocket<S>(
    stream: S,
    uri: &str,
    origin: Option<&str>,
) -> Result<crate::stream::WsByteStream<S>, LinkError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    // TLS is already applied on the caller's byte stream.
    let plain;
    let uri = if let Some(rest) = uri.strip_prefix("wss://") {
        plain = format!("ws://{rest}");
        &plain
    } else {
        uri
    };
    let request = client_request(uri, origin)?;
    let (ws, _response) = tokio_tungstenite::client_async(request, stream)
        .await
        .map_err(|e| LinkError::Protocol(format!("WebSocket connection failed: {e}")))?;
    Ok(crate::stream::WsByteStream::new(ws))
}
