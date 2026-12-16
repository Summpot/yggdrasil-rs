use std::{
    io,
    net::{Ipv6Addr, SocketAddr},
    sync::Arc,
};

use smoltcp::{
    iface::{SocketHandle, SocketSet},
    socket::tcp::{Socket, State},
};
use tokio::sync::Notify;

use crate::{
    TcpStream,
    stack::{Shared, closed, established, socket},
};

const BACKLOG: usize = 32;

pub(super) struct Backlog {
    waiting: Vec<SocketHandle>,
    pub ready: Arc<Notify>,
}

fn passive(sockets: &mut SocketSet<'static>, addr: Ipv6Addr, port: u16) -> SocketHandle {
    let mut socket = socket();
    socket
        .listen((addr, port))
        .expect("nonzero port on fresh socket");
    sockets.add(socket)
}

fn connected(state: State) -> bool {
    matches!(state, State::Established | State::CloseWait)
}

impl Backlog {
    /// smoltcp consumes the listening socket on SYN. Keep one passive socket
    /// alongside the bounded set of handshaking and not-yet-accepted streams.
    pub fn refresh(
        &mut self,
        sockets: &mut SocketSet<'static>,
        addr: Ipv6Addr,
        port: u16,
        slots: &mut usize,
    ) {
        let mut listening = false;
        self.waiting.retain(|&handle| {
            match sockets.get::<Socket>(handle).state() {
                State::Listen if !listening => listening = true,
                State::SynReceived => {}
                state if connected(state) => self.ready.notify_one(),
                _ => {
                    sockets.remove(handle);
                    *slots += 1;
                    return false;
                }
            }
            true
        });
        if !listening && self.waiting.len() < BACKLOG && *slots > 0 {
            self.waiting.push(passive(sockets, addr, port));
            *slots -= 1;
        }
    }
}

/// A listener on one virtual port. Closing it leaves accepted streams alone.
pub struct TcpListener {
    shared: Arc<Shared>,
    port: u16,
    ready: Arc<Notify>,
}

impl TcpListener {
    pub(super) fn bind(shared: Arc<Shared>, port: u16) -> io::Result<Self> {
        let ready = Arc::new(Notify::new());
        let port = {
            let mut stack = shared.stack.lock();
            stack.check_capacity()?;
            let port = if port == 0 {
                stack.ephemeral_port()?
            } else {
                port
            };
            if stack.port_in_use(port, true) {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "Yggdrasil TCP port already in use",
                ));
            }
            let handle = passive(&mut stack.sockets, shared.addr, port);
            stack.listeners.insert(
                port,
                Backlog {
                    waiting: vec![handle],
                    ready: ready.clone(),
                },
            );
            port
        };
        shared.wake.notify_one();
        Ok(Self {
            shared,
            port,
            ready,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        SocketAddr::from((self.shared.addr, self.port))
    }

    /// Cancellation-safe. A stream becomes owned by the application only
    /// when the accept call is about to return it.
    pub async fn accept(&self) -> io::Result<TcpStream> {
        loop {
            let notified = self.ready.notified();
            {
                let mut stack = self.shared.stack.lock();
                if stack.stopped {
                    return Err(closed());
                }
                let crate::stack::Stack {
                    listeners, sockets, ..
                } = &mut *stack;
                let backlog = listeners
                    .get_mut(&self.port)
                    .filter(|b| Arc::ptr_eq(&b.ready, &self.ready))
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::NotConnected, "Yggdrasil listener closed")
                    })?;
                if let Some(index) = backlog
                    .waiting
                    .iter()
                    .position(|&h| connected(sockets.get::<Socket>(h).state()))
                {
                    let handle = backlog.waiting.remove(index);
                    let socket = sockets.get_mut::<Socket>(handle);
                    established(socket);
                    let remote = socket.remote_endpoint().expect("established peer").into();
                    self.shared.wake.notify_one();
                    return Ok(TcpStream::new(
                        self.shared.clone(),
                        handle,
                        self.local_addr(),
                        remote,
                    ));
                }
            }
            notified.await;
        }
    }

    /// Wake all pending accepts and immediately release this binding.
    pub fn close(&self) {
        let mut stack = self.shared.stack.lock();
        if stack
            .listeners
            .get(&self.port)
            .is_some_and(|b| Arc::ptr_eq(&b.ready, &self.ready))
        {
            let backlog = stack.listeners.remove(&self.port).unwrap();
            for h in backlog.waiting {
                stack.sockets.remove(h);
            }
            self.ready.notify_waiters();
            self.shared.wake.notify_one();
        }
    }
}

impl Drop for TcpListener {
    fn drop(&mut self) {
        self.close();
    }
}
