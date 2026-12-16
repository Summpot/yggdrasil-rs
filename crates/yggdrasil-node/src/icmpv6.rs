//! ICMPv6 helpers matching yggdrasil-go `src/ipv6rwc/icmpv6.go`.

use crate::ipv6::{HEADER_LEN, Ipv6Packet};

/// ICMPv6 Packet Too Big (RFC 4443 type 2).
pub const ICMPV6_PACKET_TOO_BIG: u8 = 2;
/// IPv6 next-header value for ICMPv6.
pub const IPV6_NEXT_HEADER_ICMPV6: u8 = 58;

/// Build an IPv6+ICMPv6 Packet Too Big for `original`, to be written back to TUN.
///
/// Source/destination are swapped from the invoking packet. The MTU field is
/// `mtu`. Up to 512 bytes of the original packet are copied as the invoking
/// body, matching Go `ipv6rwc`.
pub fn packet_too_big(original: &[u8], mtu: u32) -> Option<Vec<u8>> {
    let header = Ipv6Packet::parse(original)?;
    let invoke_len = original.len().min(512);
    let icmp_len = 8 + invoke_len;
    let mut packet = vec![0u8; HEADER_LEN + icmp_len];

    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
    packet[6] = IPV6_NEXT_HEADER_ICMPV6;
    packet[7] = 255;
    packet[8..24].copy_from_slice(&header.destination().octets());
    packet[24..HEADER_LEN].copy_from_slice(&header.source().octets());

    packet[40] = ICMPV6_PACKET_TOO_BIG;
    packet[41] = 0;
    packet[44..48].copy_from_slice(&mtu.to_be_bytes());
    packet[48..48 + invoke_len].copy_from_slice(&original[..invoke_len]);

    let checksum = icmpv6_checksum(&packet[8..24], &packet[24..40], &packet[40..]);
    packet[42..44].copy_from_slice(&checksum.to_be_bytes());
    Some(packet)
}

/// If `packet` exceeds `mtu`, build a Packet Too Big to write back toward the host.
pub fn maybe_packet_too_big(packet: &[u8], mtu: u32) -> Option<Vec<u8>> {
    if (packet.len() as u32) > mtu {
        packet_too_big(packet, mtu)
    } else {
        None
    }
}

fn icmpv6_checksum(src: &[u8], dst: &[u8], icmp: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in src.chunks(2).chain(dst.chunks(2)) {
        sum = sum.wrapping_add(u16::from_be_bytes([chunk[0], chunk[1]]) as u32);
    }
    // Upper-layer packet length (32-bit) and next header 58.
    let len = icmp.len() as u32;
    sum = sum.wrapping_add(len >> 16);
    sum = sum.wrapping_add(len & 0xffff);
    sum = sum.wrapping_add(IPV6_NEXT_HEADER_ICMPV6 as u32);
    for chunk in icmp.chunks(2) {
        if chunk.len() == 2 {
            sum = sum.wrapping_add(u16::from_be_bytes([chunk[0], chunk[1]]) as u32);
        } else {
            sum = sum.wrapping_add((chunk[0] as u32) << 8);
        }
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !sum as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ipv6(len: usize) -> Vec<u8> {
        let mut p = vec![0u8; len];
        p[0] = 0x60;
        let payload = (len - 40) as u16;
        p[4..6].copy_from_slice(&payload.to_be_bytes());
        p[7] = 64;
        // src 2001:db8::1, dst 2001:db8::2
        p[8] = 0x20;
        p[9] = 0x01;
        p[10] = 0x0d;
        p[11] = 0xb8;
        p[23] = 1;
        p[24] = 0x20;
        p[25] = 0x01;
        p[26] = 0x0d;
        p[27] = 0xb8;
        p[39] = 2;
        p
    }

    #[test]
    fn packet_too_big_is_valid_icmpv6_type_2() {
        let original = sample_ipv6(2000);
        let pkt = packet_too_big(&original, 1280).expect("ptb");
        assert_eq!(pkt[0] >> 4, 6, "IPv6");
        assert_eq!(pkt[6], IPV6_NEXT_HEADER_ICMPV6);
        assert_eq!(pkt[40], ICMPV6_PACKET_TOO_BIG);
        assert_eq!(pkt[41], 0);
        assert_eq!(&pkt[44..48], &1280u32.to_be_bytes());
        // Source of PTB is original dest; dest of PTB is original src.
        assert_eq!(&pkt[8..24], &original[24..40]);
        assert_eq!(&pkt[24..40], &original[8..24]);
        let csum = u16::from_be_bytes([pkt[42], pkt[43]]);
        assert_ne!(csum, 0);
        // Verify checksum: recomputing over the packet with checksum zeroed
        // then comparing is done by recomputing on the on-wire bytes.
        let recomputed = icmpv6_checksum(&pkt[8..24], &pkt[24..40], &pkt[40..]);
        assert_eq!(recomputed, 0, "checksum over complete message must be 0");
    }

    #[test]
    fn oversized_tun_packet_produces_packet_too_big() {
        let original = sample_ipv6(2000);
        let ptb = maybe_packet_too_big(&original, 1280).expect("oversized");
        assert_eq!(ptb[40], ICMPV6_PACKET_TOO_BIG);
        assert!(maybe_packet_too_big(&sample_ipv6(1280), 1280).is_none());
        assert!(maybe_packet_too_big(&sample_ipv6(40), 1280).is_none());
    }
}
