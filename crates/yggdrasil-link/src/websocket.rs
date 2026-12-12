//! WebSocket link implementation.
//!
//! Supports both plain WebSocket (ws://) and WebSocket Secure (wss://) protocols.
//! This provides firewall-friendly connections and browser compatibility.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Instant;

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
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

const MAX_HTTP_HEAD: usize = 8192;

/// Return the complete header separately from any early WebSocket data.
/// Tungstenite rejects trailing bytes in its final HTTP handshake read.
async fn read_http_head<S>(stream: &mut S) -> Result<(Bytes, Bytes), LinkError>
where
    S: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut reader = stream.take(MAX_HTTP_HEAD as u64);
    let mut buf = BytesMut::with_capacity(1024);
    while buf.len() < MAX_HTTP_HEAD {
        // The delimiter can straddle two reads. Revisit only its possible prefix.
        let start = buf.len().saturating_sub(3);
        if reader.read_buf(&mut buf).await? == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "early eof").into());
        }
        if let Some(offset) = buf[start..].windows(4).position(|w| w == b"\r\n\r\n") {
            let head = buf.split_to(start + offset + 4);
            return Ok((head.freeze(), buf.freeze()));
        }
    }
    Err(LinkError::Protocol("HTTP headers too large".to_string()))
}

/// Replay the HTTP upgrade and any read-ahead before continuing on the stream.
pub struct PrefixedStream<S> {
    head: Bytes,
    read_ahead: Bytes,
    inner: S,
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for PrefixedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        for part in [&mut this.head, &mut this.read_ahead] {
            if !part.is_empty() {
                let n = part.len().min(buf.remaining());
                buf.put_slice(&part.split_to(n));
                return Poll::Ready(Ok(()));
            }
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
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
    let (head, read_ahead) = read_http_head(&mut stream).await?;
    if is_health_request(&head) {
        stream
            .write_all(HEALTH_RESPONSE)
            .await
            .map_err(LinkError::Io)?;
        stream.flush().await.map_err(LinkError::Io)?;
        return Ok(None);
    }
    let chained = PrefixedStream {
        head,
        read_ahead,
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncRead, ReadBuf};

    struct CountReads<'a> {
        data: &'a [u8],
        calls: usize,
    }
    impl AsyncRead for CountReads<'_> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.calls += 1;
            Pin::new(&mut self.data).poll_read(cx, buf)
        }
    }

    #[tokio::test]
    async fn delimiter_split_and_early_eof() {
        use tokio::io::AsyncReadExt;
        let head = b"GET /health HTTP/1.1\r\n\r\n";
        for n in 1..=3 {
            let (first, rest) = head.split_at(head.len() - n);
            let tail = [rest, b"extra"].concat();
            let mut stream = first.chain(tail.as_slice());
            let (header, extra) = read_http_head(&mut stream).await.unwrap();
            assert_eq!(&header[..], head);
            assert_eq!(&extra[..], b"extra");
            let mut partial = first;
            assert!(matches!(read_http_head(&mut partial).await,
                Err(LinkError::Io(error)) if error.kind()==io::ErrorKind::UnexpectedEof));
        }
    }

    #[tokio::test]
    async fn a_buffered_header_does_not_require_one_read_per_byte() {
        let head = format!(
            "GET /health HTTP/1.1\r\nX-Test: {}\r\n\r\n",
            "x".repeat(4096)
        );
        let mut stream = CountReads {
            data: head.as_bytes(),
            calls: 0,
        };
        let (header, extra) = read_http_head(&mut stream).await.unwrap();
        assert_eq!(header, head);
        assert!(extra.is_empty());
        assert!(
            stream.calls <= 8,
            "{} reads for {} bytes",
            stream.calls,
            head.len()
        );
    }
}
