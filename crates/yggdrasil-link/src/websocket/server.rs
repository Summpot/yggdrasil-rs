//! HTTP health checks and the incoming ygg-ws upgrade.
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::BytesMut;
use http::header::SEC_WEBSOCKET_PROTOCOL;
use tokio_tungstenite::tungstenite::handshake::server::{
    Callback, ErrorResponse, Request, Response,
};

use super::SUBPROTOCOL;
use crate::LinkError;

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
async fn read_http_head<S>(stream: &mut S) -> Result<(BytesMut, BytesMut), LinkError>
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
            return Ok((head, buf));
        }
    }
    Err(LinkError::Protocol("HTTP headers too large".to_string()))
}

/// Replay the HTTP upgrade and any read-ahead before continuing on the stream.
pub struct PrefixedStream<S> {
    // Retain the split buffers directly. Bytes would change the public
    // stream's auto traits through its internal atomic pointer.
    head: BytesMut,
    read_ahead: BytesMut,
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
                buf.put_slice(&part[..n]);
                bytes::Buf::advance(part, n);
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

struct YggProtocol;

impl Callback for YggProtocol {
    fn on_request(
        self,
        request: &Request,
        mut response: Response,
    ) -> Result<Response, ErrorResponse> {
        let offered = request
            .headers()
            .get(SEC_WEBSOCKET_PROTOCOL)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| {
                s.split(',')
                    .any(|p| p.trim().eq_ignore_ascii_case(SUBPROTOCOL))
            });
        if !offered {
            let mut error =
                ErrorResponse::new(Some("client must speak the ygg-ws subprotocol".to_string()));
            *error.status_mut() = http::StatusCode::BAD_REQUEST;
            return Err(error);
        }
        response.headers_mut().insert(
            SEC_WEBSOCKET_PROTOCOL,
            http::HeaderValue::from_static(SUBPROTOCOL),
        );
        Ok(response)
    }
}

/// Server handshake requiring the ygg-ws subprotocol.
pub async fn accept_ygg_websocket<S>(stream: S) -> Result<crate::stream::WsByteStream<S>, LinkError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let ws = tokio_tungstenite::accept_hdr_async(stream, YggProtocol)
        .await
        .map_err(|e| LinkError::Protocol(format!("WebSocket accept failed: {e}")))?;
    Ok(crate::stream::WsByteStream::new(ws))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncRead, ReadBuf};

    #[test]
    fn only_full_subprotocol_tokens_authorize_the_upgrade() {
        for protocol in [None, Some("other, not-ygg-ws"), Some("ygg-ws-extension")] {
            let mut request = Request::new(());
            if let Some(protocol) = protocol {
                request.headers_mut().insert(
                    SEC_WEBSOCKET_PROTOCOL,
                    http::HeaderValue::from_static(protocol),
                );
            }
            let error = YggProtocol
                .on_request(&request, Response::new(()))
                .unwrap_err();
            assert_eq!(error.status(), http::StatusCode::BAD_REQUEST);
            assert_eq!(
                error.body().as_deref(),
                Some("client must speak the ygg-ws subprotocol")
            );
        }

        let mut request = Request::new(());
        request.headers_mut().insert(
            SEC_WEBSOCKET_PROTOCOL,
            http::HeaderValue::from_static("other, YGG-ws , next"),
        );
        let response = YggProtocol.on_request(&request, Response::new(())).unwrap();
        assert_eq!(response.headers()[SEC_WEBSOCKET_PROTOCOL], "ygg-ws");
    }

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
