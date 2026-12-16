//! One IPv6 packet per poll gives the TCP listener a chance to replenish
//! its passive socket between SYNs. Route outgoing packets outside the lock.

use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant;
use yggdrasil_node::{Ipv6Packet, PacketSender};

const BURST: usize = 64;

#[derive(Default)]
pub(super) struct DeviceIo {
    pub incoming: Option<Vec<u8>>,
    outgoing: Vec<Vec<u8>>,
}

impl DeviceIo {
    pub fn flush(&mut self, sender: &PacketSender) {
        for raw in self.outgoing.drain(..) {
            if let Some(packet) = Ipv6Packet::parse(&raw) {
                sender.send_ipv6(packet);
            }
        }
    }
}

pub(super) struct Rx(Vec<u8>);
pub(super) struct Tx<'a>(&'a mut Vec<Vec<u8>>);

impl Device for DeviceIo {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1280;
        caps.max_burst_size = Some(BURST);
        caps
    }

    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        Some((Rx(self.incoming.take()?), Tx(&mut self.outgoing)))
    }

    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        (self.outgoing.len() < BURST).then_some(Tx(&mut self.outgoing))
    }
}

impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0; len];
        let result = f(&mut packet);
        self.0.push(packet);
        result
    }
}
