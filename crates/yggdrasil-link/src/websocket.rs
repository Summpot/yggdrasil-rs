//! WebSocket link implementation.
//!
//! Supports both plain WebSocket (ws://) and WebSocket Secure (wss://) protocols.
//! This provides firewall-friendly connections and browser compatibility.

use std::io::{self, Cursor};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Instant;

use async_trait::async_trait;
use futures::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async, tungstenite::Message};
use yggdrasil_types::PublicKey;

use crate::link::{Link, LinkConfig, LinkError, LinkInfo, PASSWORD};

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
        "Sec-WebSocket-Protocol",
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

const HEALTH_RESPONSE: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";

fn is_health_request(head: &[u8]) -> bool {
    let first = head.split(|&b| b == b'\n').next().unwrap_or(head);
    let line = std::str::from_utf8(first).unwrap_or("").trim();
    let path = line.split_whitespace().nth(1).unwrap_or("");
    let path = path.split('?').next().unwrap_or(path);
    path == "/health" || path == "/healthz"
}

async fn read_http_head<S>(stream: &mut S) -> Result<Vec<u8>, LinkError>
where
    S: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while buf.len() < 8192 {
        stream.read_exact(&mut byte).await.map_err(LinkError::Io)?;
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return Ok(buf);
        }
    }
    Err(LinkError::Protocol("HTTP headers too large".to_string()))
}

/// Replay already-read HTTP bytes then continue on `inner`.
pub struct PrefixedStream<S> {
    prefix: Cursor<Vec<u8>>,
    inner: S,
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for PrefixedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if (this.prefix.position() as usize) < this.prefix.get_ref().len() {
            Pin::new(&mut this.prefix).poll_read(cx, buf)
        } else {
            Pin::new(&mut this.inner).poll_read(cx, buf)
        }
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Accept a ygg-ws WebSocket, or answer `GET /health` / `GET /healthz` with 200/OK.
///
/// Returns `Ok(None)` when a health request was served.
pub async fn accept_ygg_websocket_or_health<S>(
    mut stream: S,
) -> Result<Option<crate::stream::WsByteStream<PrefixedStream<S>>>, LinkError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    let head = read_http_head(&mut stream).await?;
    if is_health_request(&head) {
        stream
            .write_all(HEALTH_RESPONSE)
            .await
            .map_err(LinkError::Io)?;
        stream.flush().await.map_err(LinkError::Io)?;
        return Ok(None);
    }
    let chained = PrefixedStream {
        prefix: Cursor::new(head),
        inner: stream,
    };
    accept_ygg_websocket(chained).await.map(Some)
}

/// Server handshake; requires the `ygg-ws` subprotocol.
pub async fn accept_ygg_websocket<S>(stream: S) -> Result<crate::stream::WsByteStream<S>, LinkError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

    let callback = |req: &Request, mut response: Response| {
        let has_ygg = req
            .headers()
            .get("Sec-WebSocket-Protocol")
            .and_then(|v| v.to_str().ok())
            .map(|s| {
                s.split(',')
                    .any(|p| p.trim().eq_ignore_ascii_case(SUBPROTOCOL))
            })
            .unwrap_or(false);
        if !has_ygg {
            let mut err =
                http::Response::new(Some("client must speak the ygg-ws subprotocol".to_string()));
            *err.status_mut() = http::StatusCode::BAD_REQUEST;
            return Err(err);
        }
        response.headers_mut().insert(
            "Sec-WebSocket-Protocol",
            http::HeaderValue::from_static(SUBPROTOCOL),
        );
        Ok(response)
    };

    let ws = tokio_tungstenite::accept_hdr_async(stream, callback)
        .await
        .map_err(|e| LinkError::Protocol(format!("WebSocket accept failed: {e}")))?;
    Ok(crate::stream::WsByteStream::new(ws))
}
