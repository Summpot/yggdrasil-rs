//! Wire protocol packet structures.
//!
//! This module defines the packet structures used in the wire protocol,
//! matching the Go implementation in ironwood/network.

use yggdrasil_types::{PublicKey, Signature, WireError, sizes::*};

mod path;
mod router;
mod traffic;

pub use path::{PathBroken, PathLookup, PathNotify, PathNotifyInfo};
pub use router::{RouterAnnounce, RouterSigReq, RouterSigRes};
pub use traffic::Traffic;

use crate::encoding::{WireDecode, WireEncode, chop_slice};
use crate::types::WirePacketType;

/// A self-contained message with a frame tag. Nested fields such as
/// PathNotifyInfo have a codec but cannot be sent as a top-level packet.
pub trait WirePacket: WireEncode + WireDecode {
    /// Discriminator that must precede this packet's payload.
    const TYPE: WirePacketType;
}

// Only consume a field once all its bytes are present. Each enclosing
// message decides whether trailing bytes are valid.
fn decode_key(data: &mut &[u8]) -> Result<PublicKey, WireError> {
    let mut bytes = [0; PUBLIC_KEY_SIZE];
    if !chop_slice(&mut bytes, data) {
        return Err(WireError::Decode);
    }
    Ok(PublicKey::from(bytes))
}

fn decode_signature(data: &mut &[u8]) -> Result<Signature, WireError> {
    let mut bytes = [0; SIGNATURE_SIZE];
    if !chop_slice(&mut bytes, data) {
        return Err(WireError::Decode);
    }
    Ok(Signature::from(bytes))
}
