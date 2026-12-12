//! Checked view of the fixed IPv6 header and its original packet bytes.
use std::net::Ipv6Addr;

pub(crate) const HEADER_LEN: usize = 40;

/// A packet with a complete IPv6 base header. This view makes no assertion
/// about the payload length, extension headers, or source authorization.
#[derive(Clone, Copy)]
pub struct Ipv6Packet<'a>(&'a [u8]);

impl<'a> Ipv6Packet<'a> {
    /// Recognize IPv6 even when the traffic class has non-zero high bits.
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        (bytes.len() >= HEADER_LEN && bytes[0] >> 4 == 6).then_some(Self(bytes))
    }

    pub fn as_bytes(self) -> &'a [u8] {
        self.0
    }

    pub fn source(self) -> Ipv6Addr {
        let octets: [u8; 16] = self.0[8..24].try_into().expect("checked IPv6 header");
        Ipv6Addr::from(octets)
    }

    pub fn destination(self) -> Ipv6Addr {
        let octets: [u8; 16] = self.0[24..HEADER_LEN]
            .try_into()
            .expect("checked IPv6 header");
        Ipv6Addr::from(octets)
    }

    pub fn next_header(self) -> u8 {
        self.0[6]
    }

    pub fn hop_limit(self) -> u8 {
        self.0[7]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_check_is_independent_of_payload_and_traffic_class() {
        let mut raw = [0xff; HEADER_LEN];
        raw[6] = 17;
        raw[7] = 91;
        raw[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        raw[24..].copy_from_slice(&Ipv6Addr::UNSPECIFIED.octets());
        for version in 0..=u8::MAX {
            raw[0] = version;
            let parsed = Ipv6Packet::parse(&raw);
            assert_eq!(parsed.is_some(), version >> 4 == 6);
            if let Some(packet) = parsed {
                assert_eq!(packet.source(), Ipv6Addr::LOCALHOST);
                assert_eq!(packet.destination(), Ipv6Addr::UNSPECIFIED);
                assert_eq!(packet.next_header(), 17);
                assert_eq!(packet.hop_limit(), 91);
                assert_eq!(packet.as_bytes(), raw);
            }
        }
        raw[0] = 0x60;
        for len in 0..HEADER_LEN {
            assert!(Ipv6Packet::parse(&raw[..len]).is_none());
        }
    }
}
