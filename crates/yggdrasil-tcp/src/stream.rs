use std::{
    future::poll_fn,
    io,
    net::{SocketAddr, SocketAddrV6},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use smoltcp::{
    iface::SocketHandle,
    socket::tcp::{RecvError, Socket, State},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::stack::{Shared, closed, established, socket};

/// A bidirectional TCP stream. Reads and writes operate directly on the
/// smoltcp buffers, registering a waker under the same lock as the state check.
pub struct TcpStream {
    shared: Arc<Shared>,
    handle: SocketHandle,
    local: SocketAddr,
    peer: SocketAddr,
}

impl TcpStream {
    pub(super) fn new(
        shared: Arc<Shared>,
        handle: SocketHandle,
        local: SocketAddr,
        peer: SocketAddr,
    ) -> Self {
        Self {
            shared,
            handle,
            local,
            peer,
        }
    }

    pub(super) async fn connect(shared: Arc<Shared>, peer: SocketAddrV6) -> io::Result<Self> {
        let (handle, local) = {
            let mut stack = shared.stack.lock();
            stack.check_capacity()?;
            let port = stack.ephemeral_port()?;
            let mut socket = socket();
            socket
                .connect(stack.iface.context(), peer, (shared.addr, port))
                .map_err(io::Error::other)?;
            (
                stack.sockets.add(socket),
                SocketAddr::from((shared.addr, port)),
            )
        };
        let stream = Self::new(shared, handle, local, SocketAddr::V6(peer));
        stream.shared.wake.notify_one();
        poll_fn(|cx| {
            let mut stack = stream.shared.stack.lock();
            if stack.stopped {
                return Poll::Ready(Err(closed()));
            }
            let s = stack.sockets.get_mut::<Socket>(handle);
            match s.state() {
                State::SynSent | State::SynReceived => {
                    s.register_send_waker(cx.waker());
                    Poll::Pending
                }
                State::Established | State::CloseWait => {
                    established(s);
                    Poll::Ready(Ok(()))
                }
                _ => Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "Yggdrasil TCP handshake failed",
                ))),
            }
        })
        .await?;
        Ok(stream)
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.peer
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut stack = self.shared.stack.lock();
        if stack.stopped {
            return Poll::Ready(Err(closed()));
        }
        let s = stack.sockets.get_mut::<Socket>(self.handle);
        let n = buf.remaining().min(s.recv_queue());
        match s.recv_slice(buf.initialize_unfilled_to(n)) {
            Ok(0) => {
                s.register_recv_waker(cx.waker());
                Poll::Pending
            }
            Ok(n) => {
                buf.advance(n);
                self.shared.wake.notify_one();
                Poll::Ready(Ok(()))
            }
            Err(RecvError::Finished) => Poll::Ready(Ok(())),
            Err(RecvError::InvalidState) => Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
        }
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut stack = self.shared.stack.lock();
        if stack.stopped {
            return Poll::Ready(Err(closed()));
        }
        let s = stack.sockets.get_mut::<Socket>(self.handle);
        match s.send_slice(buf) {
            Ok(0) => {
                s.register_send_waker(cx.waker());
                Poll::Pending
            }
            Ok(n) => {
                self.shared.wake.notify_one();
                Poll::Ready(Ok(n))
            }
            Err(_) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Writes have already entered the TCP send queue.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut stack = self.shared.stack.lock();
        stack.sockets.get_mut::<Socket>(self.handle).close();
        self.shared.wake.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        self.shared.stack.lock().release(self.handle);
        self.shared.wake.notify_one();
    }
}
