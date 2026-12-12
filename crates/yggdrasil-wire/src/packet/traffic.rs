use crate::encoding::*;
use crate::types::WirePacketType;
use yggdrasil_types::{PeerPort, PublicKey, WireError, sizes::*};

use super::{WirePacket, decode_key};

/// Traffic packet for routing actual data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Traffic {
    /// Path through the network (peer ports)
    pub path: Vec<PeerPort>,
    /// Return path from source
    pub from: Vec<PeerPort>,
    /// Source node's public key
    pub source: PublicKey,
    /// Destination node's public key
    pub dest: PublicKey,
    /// Watermark for loop prevention
    pub watermark: u64,
    /// Payload data
    pub payload: Vec<u8>,
}

impl Traffic {
    /// Create a new traffic packet.
    pub fn new(source: PublicKey, dest: PublicKey, payload: Vec<u8>) -> Self {
        Self {
            path: Vec::new(),
            from: Vec::new(),
            source,
            dest,
            watermark: u64::MAX,
            payload,
        }
    }

    /// Copy data from another traffic packet (reusing allocations).
    pub fn copy_from(&mut self, other: &Traffic) {
        self.path.clear();
        self.path.extend_from_slice(&other.path);
        self.from.clear();
        self.from.extend_from_slice(&other.from);
        self.source = other.source;
        self.dest = other.dest;
        self.watermark = other.watermark;
        self.payload.clear();
        self.payload.extend_from_slice(&other.payload);
    }

    /// Get the wire packet type for this packet.
    pub fn wire_type() -> WirePacketType {
        Self::TYPE
    }
}

impl WirePacket for Traffic {
    const TYPE: WirePacketType = WirePacketType::Traffic;
}

impl WireEncode for Traffic {
    fn wire_size(&self) -> usize {
        path_size(&self.path)
            + path_size(&self.from)
            + PUBLIC_KEY_SIZE
            + PUBLIC_KEY_SIZE
            + varint_size(self.watermark)
            + self.payload.len()
    }

    fn wire_encode(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        encode_path(out, &self.path);
        encode_path(out, &self.from);
        out.extend_from_slice(self.source.as_bytes());
        out.extend_from_slice(self.dest.as_bytes());
        encode_varint(out, self.watermark);
        out.extend_from_slice(&self.payload);
        Ok(())
    }
}

impl WireDecode for Traffic {
    fn wire_decode(data: &mut &[u8]) -> Result<Self, WireError> {
        let path = chop_path(data).ok_or(WireError::Decode)?;
        let from = chop_path(data).ok_or(WireError::Decode)?;

        let source = decode_key(data)?;
        let dest = decode_key(data)?;

        let watermark = chop_varint(data).ok_or(WireError::Decode)?;

        // Remaining data is the payload
        let payload = data.to_vec();
        *data = &[];

        Ok(Self {
            path,
            from,
            source,
            dest,
            watermark,
            payload,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use yggdrasil_types::PrivateKey;

    #[test]
    fn test_traffic_roundtrip() {
        let private = PrivateKey::generate();
        let public = private.public_key();

        let traffic = Traffic {
            path: vec![1, 2, 3],
            from: vec![4, 5],
            source: public,
            dest: public,
            watermark: u64::MAX,
            payload: b"Hello, World!".to_vec(),
        };

        let mut buf = Vec::new();
        traffic.wire_encode(&mut buf).unwrap();
        assert_eq!(buf.len(), traffic.wire_size());

        let mut data = buf.as_slice();
        let decoded = Traffic::wire_decode(&mut data).unwrap();
        assert_eq!(decoded, traffic);
        assert!(data.is_empty());
    }
}
