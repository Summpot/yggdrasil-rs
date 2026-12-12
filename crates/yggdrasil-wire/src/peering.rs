//! Peer discovery and signed link metadata must agree on these wire values.

use blake2::{Blake2b512, Digest};
use yggdrasil_types::sizes::PUBLIC_KEY_SIZE;

pub const PROTOCOL_VERSION_MAJOR: u16 = 0;
pub const PROTOCOL_VERSION_MINOR: u16 = 5;

/// Both version components must match before a peer can be used.
pub fn compatible(major: u16, minor: u16) -> bool {
    (major, minor) == (PROTOCOL_VERSION_MAJOR, PROTOCOL_VERSION_MINOR)
}

/// Bytes advertised by multicast and signed by the link handshake.
///
/// The Rust wire format prefixes the password to the key before hashing.
/// Switching to keyed BLAKE2b would change existing non-empty password digests.
pub fn peering_digest(password: &[u8], public_key: &[u8; PUBLIC_KEY_SIZE]) -> [u8; 64] {
    Blake2b512::new_with_prefix(password)
        .chain_update(public_key)
        .finalize()
        .into()
}
