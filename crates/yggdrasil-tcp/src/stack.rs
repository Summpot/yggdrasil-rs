//! Socket ownership and the shared smoltcp event loop. A handle belongs to
//! exactly one of a listener, a stream (including a dial), or the drain list.

use std::{collections::HashMap, io, net::Ipv6Addr, sync::Arc, time::Duration};

use parking_lot::Mutex;
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    socket::{AnySocket, tcp},
    time::Instant,
    wire::{HardwareAddress, IpAddress, IpCidr},
};
use tokio::{sync::Notify, task::JoinHandle};
use yggdrasil_node::{NETWORK_PREFIX, PacketReceiver, PacketSender};

use crate::{device::DeviceIo, listener::Backlog};

const MAX_SOCKETS: usize = 1024;
const BUFFER: usize = 64 * 1024;
const EPHEMERAL: u16 = 49152;
const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) fn socket() -> tcp::Socket<'static> {
    let buffer = || tcp::SocketBuffer::new(vec![0; BUFFER]);
    let mut socket = tcp::Socket::new(buffer(), buffer());
    socket.set_nagle_enabled(false);
    socket.set_timeout(Some(smoltcp::time::Duration::from_secs(15)));
    socket
}

pub(super) fn established(socket: &mut tcp::Socket<'_>) {
    socket.set_keep_alive(Some(smoltcp::time::Duration::from_secs(20)));
    socket.set_timeout(Some(smoltcp::time::Duration::from_secs(60)));
}

pub(super) fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "Yggdrasil network closed")
}

pub(super) struct Stack {
    pub iface: Interface,
    pub sockets: SocketSet<'static>,
    pub listeners: HashMap<u16, Backlog>,
    pub stopped: bool,
    draining: Vec<(SocketHandle, tokio::time::Instant)>,
    next_port: u16,
}

impl Stack {
    pub fn check_capacity(&self) -> io::Result<()> {
        if self.stopped {
            return Err(closed());
        }
        if self.sockets.iter().count() >= MAX_SOCKETS {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "TCP socket limit reached",
            ));
        }
        Ok(())
    }

    // Rebinding a listener leaves earlier accepted streams identified by
    // their four-tuples. Outbound source ports stay reserved until released.
    pub fn port_in_use(&self, port: u16, binding_listener: bool) -> bool {
        self.listeners.contains_key(&port)
            || self.sockets.iter().any(|(_, s)| {
                tcp::Socket::downcast(s)
                    .filter(|s| !binding_listener || s.listen_endpoint().port != port)
                    .and_then(|s| s.local_endpoint())
                    .is_some_and(|local| local.port == port)
            })
    }

    pub fn ephemeral_port(&mut self) -> io::Result<u16> {
        for _ in EPHEMERAL..=u16::MAX {
            let port = self.next_port;
            self.next_port = port.checked_add(1).unwrap_or(EPHEMERAL);
            if !self.port_in_use(port, false) {
                return Ok(port);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no free ephemeral ports",
        ))
    }

    pub fn release(&mut self, handle: SocketHandle) {
        let s = self.sockets.get_mut::<tcp::Socket>(handle);
        s.close();
        if self.stopped || !s.is_open() {
            self.sockets.remove(handle);
        } else {
            // Keep transmitting queued bytes and FIN after the application
            // drops the stream. An unreachable peer cannot hold a slot forever.
            self.draining
                .push((handle, tokio::time::Instant::now() + DRAIN_TIMEOUT));
        }
    }

    fn poll(&mut self, now: Instant, device: &mut DeviceIo, addr: Ipv6Addr) -> Option<Duration> {
        self.iface.poll(now, device, &mut self.sockets);
        let clock = tokio::time::Instant::now();
        self.draining.retain(|&(h, end)| {
            if clock >= end || !self.sockets.get::<tcp::Socket>(h).is_open() {
                self.sockets.remove(h);
                return false;
            }
            true
        });
        if !self.listeners.is_empty() {
            let mut slots = MAX_SOCKETS.saturating_sub(self.sockets.iter().count());
            for (&port, backlog) in &mut self.listeners {
                backlog.refresh(&mut self.sockets, addr, port, &mut slots);
            }
        }
        let next = self
            .iface
            .poll_delay(now, &self.sockets)
            .map(Duration::from);
        let expiry = self
            .draining
            .first()
            .map(|(_, end)| end.saturating_duration_since(clock));
        next.into_iter().chain(expiry).min()
    }
}

pub(super) struct Shared {
    pub addr: Ipv6Addr,
    pub stack: Mutex<Stack>,
    pub wake: Notify,
}

impl Shared {
    fn stop(&self) {
        let mut stack = self.stack.lock();
        if stack.stopped {
            return;
        }
        stack.stopped = true;
        for (_, socket) in stack.sockets.iter_mut() {
            if let Some(s) = tcp::Socket::downcast_mut(socket) {
                s.abort();
            }
        }
        for listener in stack.listeners.values() {
            listener.ready.notify_waiters();
        }
    }
}

pub(super) struct Driver {
    pub shared: Arc<Shared>,
    task: JoinHandle<()>,
}

impl Driver {
    pub fn start(addr: Ipv6Addr, sender: PacketSender, packets: PacketReceiver) -> Self {
        let mut device = DeviceIo::default();
        let mut cfg = Config::new(HardwareAddress::Ip);
        cfg.random_seed = rand::random();
        let mut iface = Interface::new(cfg, &mut device, Instant::from_millis(0));
        iface.update_ip_addrs(|ips| {
            ips.push(IpCidr::new(IpAddress::Ipv6(addr), NETWORK_PREFIX.1))
                .expect("interface has room for a single address");
        });
        let shared = Arc::new(Shared {
            addr,
            wake: Notify::new(),
            stack: Mutex::new(Stack {
                iface,
                sockets: SocketSet::new(vec![]),
                stopped: false,
                listeners: HashMap::new(),
                draining: Vec::new(),
                next_port: rand::random_range(EPHEMERAL..=u16::MAX),
            }),
        });
        let task = tokio::spawn(run(Arc::clone(&shared), device, sender, packets));
        Self { shared, task }
    }

    pub async fn shutdown(mut self) {
        self.shared.stop();
        self.task.abort();
        let _ = (&mut self.task).await;
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        self.shared.stop();
        self.task.abort();
    }
}

async fn run(
    shared: Arc<Shared>,
    mut device: DeviceIo,
    sender: PacketSender,
    mut packets: PacketReceiver,
) {
    let start = tokio::time::Instant::now();
    loop {
        let now = Instant::from_micros(start.elapsed().as_micros() as i64);
        let delay = {
            let mut stack = shared.stack.lock();
            if stack.stopped {
                return;
            }
            stack.poll(now, &mut device, shared.addr)
        };
        device.flush(&sender);
        tokio::select! {
            packet = packets.recv() => match packet {
                Some(packet) => device.incoming = Some(packet),
                None => break,
            },
            _ = shared.wake.notified() => {},
            _ = async {
                match delay {
                    None => std::future::pending().await,
                    Some(Duration::ZERO) => tokio::task::yield_now().await,
                    Some(wait) => tokio::time::sleep(wait).await,
                }
            } => {},
        }
    }
    shared.stop();
}
