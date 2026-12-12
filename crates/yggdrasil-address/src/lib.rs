//! IPv6 address derivation for the Yggdrasil network.
//!
//! This crate provides types and functions for working with Yggdrasil IPv6 addresses
//! and subnets. They encode a prefix of the Ed25519 public key.
//!
//! # Address Format
//!
//! Yggdrasil addresses start with the prefix `02` and encode information about
//! the public key in a compressed format:
//!
//! - Byte 0: Prefix (`0x02`)
//! - Byte 1: Number of leading 1 bits in the inverted public key
//! - Bytes 2-15: Truncated inverted public key (after removing leading 1s and first 0)
//!
//! Subnets use the same format but set the last bit of the prefix to 1 (`0x03`).

use std::net::Ipv6Addr;
use yggdrasil_types::{PublicKey, sizes::PUBLIC_KEY_SIZE};

/// The address prefix used by Yggdrasil.
/// The current implementation uses `0x02` for addresses.
pub const ADDRESS_PREFIX: [u8; 1] = [0x02];
const SUBNET_FLAG: u8 = 1;
const SUBNET_PREFIX: u8 = ADDRESS_PREFIX[0] | SUBNET_FLAG;

/// Network and prefix length covering both node and routed subnet addresses.
pub const NETWORK_PREFIX: (Ipv6Addr, u8) = (
    Ipv6Addr::new(
        u16::from_be_bytes([ADDRESS_PREFIX[0], 0]),
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ),
    7,
);

/// An IPv6 address in the Yggdrasil address range.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Address([u8; 16]);

/// An IPv6 /64 subnet in the Yggdrasil subnet range.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Subnet([u8; 8]);

impl Address {
    /// Create an address from raw bytes.
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Get the raw bytes of the address.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Returns true if this address falls within the range used by nodes in the network.
    pub fn is_valid(&self) -> bool {
        self.0[0] == ADDRESS_PREFIX[0]
    }

    /// Check membership in the whole network, including routed subnets.
    pub fn is_in_network(&self) -> bool {
        self.0[0] & !SUBNET_FLAG == ADDRESS_PREFIX[0]
    }

    /// Derive the routed subnet from the node's address.
    pub fn subnet(&self) -> Subnet {
        let mut bytes = [0; 8];
        bytes.copy_from_slice(&self.0[..8]);
        bytes[0] |= SUBNET_FLAG;
        Subnet(bytes)
    }

    /// Get the partial public key that can be reconstructed from this address.
    /// This is used for key lookup in the routing protocol.
    pub fn get_key(&self) -> PublicKey {
        // Unknown low bits are ones. Restore the leading zeroes and leave
        // the first one (the omitted delimiter) in place.
        let mut key = [0xff; PUBLIC_KEY_SIZE];
        let leading = usize::from(self.0[1]);
        key[..leading / 8].fill(0);
        key[leading / 8] >>= leading % 8;
        let start = leading + 1;
        for (i, &byte) in self.0[2..].iter().enumerate() {
            for bit in 0..8 {
                let index = start + 8 * i + bit;
                if index >= key.len() * 8 {
                    return PublicKey::from(key);
                }
                if byte & (0x80 >> bit) != 0 {
                    key[index / 8] &= !(0x80 >> (index % 8));
                }
            }
        }
        PublicKey::from(key)
    }

    /// Convert to a standard IPv6 address format string.
    pub fn to_ipv6_string(&self) -> String {
        self.to_string()
    }
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The public text format keeps all eight groups, including zeroes.
        for (i, word) in Ipv6Addr::from(self.0).segments().iter().enumerate() {
            if i != 0 {
                f.write_str(":")?;
            }
            write!(f, "{word:x}")?;
        }
        Ok(())
    }
}

impl Subnet {
    /// Number of bits in a routed subnet.
    pub const PREFIX_LEN: u8 = 64;

    /// Create a subnet from raw bytes.
    pub fn from_bytes(bytes: [u8; 8]) -> Self {
        Self(bytes)
    }

    /// Get the raw bytes of the subnet.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; 8] {
        &self.0
    }

    /// Returns true if this subnet falls within the range usable by the network.
    pub fn is_valid(&self) -> bool {
        self.0[0] == SUBNET_PREFIX
    }

    /// IPv6 network address with the host portion set to zero.
    pub fn network(&self) -> Ipv6Addr {
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(&self.0);
        Ipv6Addr::from(bytes)
    }

    /// Get the partial public key that can be reconstructed from this subnet.
    pub fn get_key(&self) -> PublicKey {
        Address(self.network().octets()).get_key()
    }

    /// Convert to a subnet string format (CIDR notation).
    pub fn to_cidr_string(&self) -> String {
        self.to_string()
    }
}

impl std::fmt::Display for Subnet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}/{}",
            Address(self.network().octets()),
            Self::PREFIX_LEN
        )
    }
}

/// Derive the node address from a fixed-size public key. Partial keys
/// reconstructed by the router are valid input here as well.
pub fn addr_for_key(public_key: &PublicKey) -> Option<Address> {
    let key = public_key.as_bytes();
    let mut addr = [0; 16];
    addr[0] = ADDRESS_PREFIX[0];
    // Leading ones in the inverted key are leading zeroes in the input.
    let Some(first) = key.iter().position(|&b| b != 0) else {
        // The one-byte count wraps for an all-zero key. Preserve the
        // original release and Go encoding even with overflow checks on.
        return Some(Address(addr));
    };
    let leading = first * 8 + key[first].leading_zeros() as usize;
    addr[1] = leading as u8;
    let start = leading + 1;
    let tail = &key[start / 8..];
    let shift = start % 8;

    // Only complete bytes after the delimiter are retained. An incomplete
    // final byte is discarded, and the rest of the address stays zero.
    if shift == 0 {
        for (out, byte) in addr[2..].iter_mut().zip(tail) {
            *out = !byte;
        }
    } else {
        for (out, pair) in addr[2..].iter_mut().zip(tail.windows(2)) {
            *out = !((pair[0] << shift) | (pair[1] >> (8 - shift)));
        }
    }
    Some(Address(addr))
}

/// Derive an IPv6 /64 subnet from an Ed25519 public key.
///
/// The subnet is derived the same way as the address, but with the last bit
/// of the prefix set to 1 to indicate it's a subnet rather than an address.
pub fn subnet_for_key(public_key: &PublicKey) -> Option<Subnet> {
    addr_for_key(public_key).map(|address| address.subnet())
}

#[cfg(test)]
mod tests {
    use super::*;
    use yggdrasil_types::PrivateKey;

    #[test]
    fn test_address_prefix() {
        let private = PrivateKey::generate();
        let public = private.public_key();

        let addr = addr_for_key(&public).unwrap();
        assert!(addr.is_valid());
        assert_eq!(addr.0[0], 0x02);
    }

    #[test]
    fn test_subnet_prefix() {
        let private = PrivateKey::generate();
        let public = private.public_key();

        let subnet = subnet_for_key(&public).unwrap();
        assert!(subnet.is_valid());
        assert_eq!(subnet.0[0], 0x03); // Prefix with subnet bit set
    }

    #[test]
    fn test_address_key_roundtrip() {
        let private = PrivateKey::generate();
        let public = private.public_key();

        let addr = addr_for_key(&public).unwrap();
        let recovered = addr.get_key();

        // The recovered key is a partial key, so we can only verify
        // that it generates the same address
        let addr2 = addr_for_key(&recovered).unwrap();

        assert_eq!(addr, addr2);
    }

    #[test]
    fn test_subnet_key_roundtrip() {
        let private = PrivateKey::generate();
        let public = private.public_key();

        let subnet = subnet_for_key(&public).unwrap();
        let recovered = subnet.get_key();

        // Verify the subnet generation works
        let subnet2 = subnet_for_key(&recovered);
        assert_eq!(subnet2, Some(subnet));
    }

    #[test]
    fn test_address_display() {
        let private = PrivateKey::generate();
        let public = private.public_key();

        let addr = addr_for_key(&public).unwrap();
        let display = addr.to_string();

        // Should be a valid IPv6 format
        assert!(display.contains(':'));
    }

    #[test]
    fn test_subnet_display() {
        let private = PrivateKey::generate();
        let public = private.public_key();

        let subnet = subnet_for_key(&public).unwrap();
        let display = subnet.to_string();

        // Should be in CIDR notation
        assert!(display.ends_with("/64"));
    }
    #[test]
    fn every_leading_bit_count_round_trips_the_retained_prefix() {
        // Fill the suffix with a non-uniform pattern to expose bit shifts.
        for leading in 0..256 {
            let mut bytes = [0x5a; 32];
            bytes[..leading / 8].fill(0);
            let shift = leading % 8;
            bytes[leading / 8] = 0xd3 >> shift;
            let key = PublicKey::from(bytes);
            let address = addr_for_key(&key).unwrap();
            assert_eq!(usize::from(address.0[1]), leading);
            assert_eq!(addr_for_key(&address.get_key()), Some(address));
            let subnet = subnet_for_key(&key).unwrap();
            assert_eq!(&subnet.0[1..], &address.0[1..8]);
            assert_eq!(subnet_for_key(&subnet.get_key()), Some(subnet));
        }
    }

    #[test]
    fn incomplete_final_byte_stays_zero_and_empty_key_keeps_release_encoding() {
        let mut key = [0; 32];
        key[31] = 0x80;
        let mut expected = [0; 16];
        expected[0] = 2;
        expected[1] = 248;
        assert_eq!(addr_for_key(&key.into()).unwrap().0, expected);
        expected[1] = 0;
        assert_eq!(addr_for_key(&PublicKey::default()).unwrap().0, expected);
    }

    #[test]
    fn routed_prefix_covers_exactly_the_two_address_kinds() {
        let (network, bits) = NETWORK_PREFIX;
        assert_eq!(network, "200::".parse::<Ipv6Addr>().unwrap());
        assert_eq!(bits, 7);
        assert_eq!(Subnet::PREFIX_LEN, 64);
        let mask = u128::MAX << (128 - bits);
        for first in 0..=u8::MAX {
            let mut raw = [0x57; 16];
            raw[0] = first;
            let addr = Address::from_bytes(raw);
            let subnet = Subnet::from_bytes(raw[..8].try_into().unwrap());
            assert_eq!(addr.is_valid(), first == 2);
            assert_eq!(subnet.is_valid(), first == 3);
            assert_eq!(addr.is_in_network(), addr.is_valid() || subnet.is_valid());
            assert_eq!(
                addr.is_in_network(),
                u128::from_be_bytes(raw) & mask == u128::from(network)
            );
        }
    }

    #[test]
    fn network_address_and_text_keep_the_zero_host_bits() {
        let addr = Address::from_bytes([2, 1, 0, 2, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 9]);
        assert_eq!(addr.to_ipv6_string(), "201:2:0:4:0:0:0:9");
        assert_eq!(
            addr.subnet().network(),
            "301:2:0:4::".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(addr.subnet().to_cidr_string(), "301:2:0:4:0:0:0:0/64");
    }
}
