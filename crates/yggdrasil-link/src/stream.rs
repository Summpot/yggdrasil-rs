//! Byte-stream adapters so QUIC and WebSocket look like TCP to the handshake
//! and peer handler.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes, BytesMut};
use futures::{Sink, Stream};
use pin_project_lite::pin_project;
use quinn::{Connection, Endpoint, RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;

/// Bidirectional QUIC stream used as a Yggdrasil byte pipe.
///
/// Holds the parent connection (and optional client endpoint) so they are not
/// dropped while the stream is in use.
pub struct QuicBiStream {
    send: SendStream,
    recv: RecvStream,
    _conn: Connection,
    _endpoint: Option<Endpoint>,
}

impl QuicBiStream {
    /// Wrap an accepted or opened bidirectional stream.
    pub fn new(
        send: SendStream,
        recv: RecvStream,
        conn: Connection,
        endpoint: Option<Endpoint>,
    ) -> Self {
        Self {
            send,
            recv,
            _conn: conn,
            _endpoint: endpoint,
        }
    }
}

impl AsyncRead for QuicBiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicBiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map(|r| r.map_err(io::Error::other))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send)
            .poll_flush(cx)
            .map(|r| r.map_err(io::Error::other))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send)
            .poll_shutdown(cx)
            .map(|r| r.map_err(io::Error::other))
    }
}

pin_project! {
    /// WebSocket binary-message byte stream, matching Go `websocket.NetConn`.
    ///
    /// Writes accumulate until `poll_flush`, which emits one binary frame.
    pub struct WsByteStream<S> {
        #[pin]
        inner: WebSocketStream<S>,
        read_buf: Bytes,
        write_buf: BytesMut,
        closed: bool,
    }
}

impl<S> WsByteStream<S> {
    /// Wrap an established WebSocket.
    pub fn new(inner: WebSocketStream<S>) -> Self {
        Self {
            inner,
            read_buf: Bytes::new(),
            write_buf: BytesMut::new(),
            closed: false,
        }
    }
}

impl<S> AsyncRead for WsByteStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut this = self.project();
        if *this.closed {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !this.read_buf.is_empty() {
                let n = buf.remaining().min(this.read_buf.len());
                buf.put_slice(&this.read_buf[..n]);
                this.read_buf.advance(n);
                return Poll::Ready(Ok(()));
            }
            match this.inner.as_mut().poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    *this.closed = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(Message::Binary(data)))) => {
                    *this.read_buf = data;
                    if this.read_buf.is_empty() {
                        continue;
                    }
                }
                Poll::Ready(Some(Ok(Message::Ping(_))))
                | Poll::Ready(Some(Ok(Message::Pong(_))))
                | Poll::Ready(Some(Ok(Message::Frame(_))))
                | Poll::Ready(Some(Ok(Message::Text(_)))) => continue,
                Poll::Ready(Some(Ok(Message::Close(_)))) => {
                    *this.closed = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(e))) => {
                    *this.closed = true;
                    return Poll::Ready(Err(io::Error::other(e)));
                }
            }
        }
    }
}

impl<S> AsyncWrite for WsByteStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.project();
        if *this.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "websocket closed",
            )));
        }
        this.write_buf.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut this = self.project();
        if *this.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "websocket closed",
            )));
        }
        if !this.write_buf.is_empty() {
            match this.inner.as_mut().poll_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    *this.closed = true;
                    return Poll::Ready(Err(io::Error::other(e)));
                }
                Poll::Ready(Ok(())) => {
                    let data = this.write_buf.split().freeze();
                    if let Err(e) = this.inner.as_mut().start_send(Message::Binary(data)) {
                        *this.closed = true;
                        return Poll::Ready(Err(io::Error::other(e)));
                    }
                }
            }
        }
        match this.inner.as_mut().poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => {
                *this.closed = true;
                Poll::Ready(Err(io::Error::other(e)))
            }
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut this = self.project();
        *this.closed = true;
        match this.inner.as_mut().start_send(Message::Close(None)) {
            Ok(()) | Err(_) => {}
        }
        match this.inner.poll_close(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(io::Error::other(e))),
        }
    }
}
