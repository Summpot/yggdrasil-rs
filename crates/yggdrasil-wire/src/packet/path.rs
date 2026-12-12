use crate::encoding::*;
use crate::types::WirePacketType;
use yggdrasil_types::{PeerPort, PrivateKey, PublicKey, Signature, WireError, sizes::*};

use super::{WirePacket, decode_key, decode_signature};

/// Path lookup request for finding routes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathLookup {
    /// Source node requesting the lookup
    pub source: PublicKey,
    /// Destination being looked up
    pub dest: PublicKey,
    /// Path from source (for response routing)
    pub from: Vec<PeerPort>,
}

impl PathLookup {
    /// Get the wire packet type for this packet.
    pub fn wire_type() -> WirePacketType {
        Self::TYPE
    }
}

impl WirePacket for PathLookup {
    const TYPE: WirePacketType = WirePacketType::ProtoPathLookup;
}

impl WireEncode for PathLookup {
    fn wire_size(&self) -> usize {
        PUBLIC_KEY_SIZE + PUBLIC_KEY_SIZE + path_size(&self.from)
    }

    fn wire_encode(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        out.extend_from_slice(self.source.as_bytes());
        out.extend_from_slice(self.dest.as_bytes());
        encode_path(out, &self.from);
        Ok(())
    }
}

impl WireDecode for PathLookup {
    fn wire_decode(data: &mut &[u8]) -> Result<Self, WireError> {
        let source = decode_key(data)?;
        let dest = decode_key(data)?;

        let from = chop_path(data).ok_or(WireError::Decode)?;

        if !data.is_empty() {
            return Err(WireError::Decode);
        }

        Ok(Self { source, dest, from })
    }
}

/// Path notify info (signed by source).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathNotifyInfo {
    /// Sequence number
    pub seq: u64,
    /// Path from root to source (coords)
    pub path: Vec<PeerPort>,
    /// Signature from the source key
    pub sig: Signature,
}

impl PathNotifyInfo {
    /// Check if two PathNotifyInfo are equal (ignoring signature).
    pub fn content_eq(&self, other: &Self) -> bool {
        self.seq == other.seq && self.path == other.path
    }

    /// Get the bytes that should be signed.
    pub fn bytes_for_sig(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_fields(&mut out);
        out
    }

    fn encode_fields(&self, out: &mut Vec<u8>) {
        encode_varint(out, self.seq);
        encode_path(out, &self.path);
    }

    /// Sign this info with the given private key.
    pub fn sign(&mut self, key: &PrivateKey) {
        let msg = self.bytes_for_sig();
        self.sig = key.sign(&msg);
    }

    /// Verify the signature with the given public key.
    pub fn verify(&self, key: &PublicKey) -> bool {
        let msg = self.bytes_for_sig();
        key.verify(&msg, &self.sig)
    }
}

impl WireEncode for PathNotifyInfo {
    fn wire_size(&self) -> usize {
        varint_size(self.seq) + path_size(&self.path) + SIGNATURE_SIZE
    }

    fn wire_encode(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        self.encode_fields(out);
        out.extend_from_slice(self.sig.as_bytes());
        Ok(())
    }
}

impl WireDecode for PathNotifyInfo {
    fn wire_decode(data: &mut &[u8]) -> Result<Self, WireError> {
        let seq = chop_varint(data).ok_or(WireError::Decode)?;
        let path = chop_path(data).ok_or(WireError::Decode)?;

        let sig = decode_signature(data)?;

        if !data.is_empty() {
            return Err(WireError::Decode);
        }

        Ok(Self { seq, path, sig })
    }
}

/// Path notification with routing info.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathNotify {
    /// Path to route this notification
    pub path: Vec<PeerPort>,
    /// Watermark for loop prevention
    pub watermark: u64,
    /// Source of the notification
    pub source: PublicKey,
    /// Destination for the notification
    pub dest: PublicKey,
    /// Signed path info
    pub info: PathNotifyInfo,
}

impl PathNotify {
    /// Verify the notification signature.
    pub fn check(&self) -> bool {
        self.info.verify(&self.source)
    }

    /// Get the wire packet type for this packet.
    pub fn wire_type() -> WirePacketType {
        Self::TYPE
    }
}

impl WirePacket for PathNotify {
    const TYPE: WirePacketType = WirePacketType::ProtoPathNotify;
}

impl WireEncode for PathNotify {
    fn wire_size(&self) -> usize {
        path_size(&self.path)
            + varint_size(self.watermark)
            + PUBLIC_KEY_SIZE
            + PUBLIC_KEY_SIZE
            + self.info.wire_size()
    }

    fn wire_encode(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        encode_path(out, &self.path);
        encode_varint(out, self.watermark);
        out.extend_from_slice(self.source.as_bytes());
        out.extend_from_slice(self.dest.as_bytes());
        self.info.wire_encode(out)
    }
}

impl WireDecode for PathNotify {
    fn wire_decode(data: &mut &[u8]) -> Result<Self, WireError> {
        let path = chop_path(data).ok_or(WireError::Decode)?;
        let watermark = chop_varint(data).ok_or(WireError::Decode)?;

        let source = decode_key(data)?;
        let dest = decode_key(data)?;

        let info = PathNotifyInfo::wire_decode(data)?;

        Ok(Self {
            path,
            watermark,
            source,
            dest,
            info,
        })
    }
}

/// Path broken notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathBroken {
    /// Path to route this notification
    pub path: Vec<PeerPort>,
    /// Watermark for loop prevention
    pub watermark: u64,
    /// Source of the notification
    pub source: PublicKey,
    /// Destination for the notification
    pub dest: PublicKey,
}

impl PathBroken {
    /// Get the wire packet type for this packet.
    pub fn wire_type() -> WirePacketType {
        Self::TYPE
    }
}

impl WirePacket for PathBroken {
    const TYPE: WirePacketType = WirePacketType::ProtoPathBroken;
}

impl WireEncode for PathBroken {
    fn wire_size(&self) -> usize {
        path_size(&self.path) + varint_size(self.watermark) + PUBLIC_KEY_SIZE + PUBLIC_KEY_SIZE
    }

    fn wire_encode(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        encode_path(out, &self.path);
        encode_varint(out, self.watermark);
        out.extend_from_slice(self.source.as_bytes());
        out.extend_from_slice(self.dest.as_bytes());
        Ok(())
    }
}

impl WireDecode for PathBroken {
    fn wire_decode(data: &mut &[u8]) -> Result<Self, WireError> {
        let path = chop_path(data).ok_or(WireError::Decode)?;
        let watermark = chop_varint(data).ok_or(WireError::Decode)?;

        let source = decode_key(data)?;
        let dest = decode_key(data)?;

        if !data.is_empty() {
            return Err(WireError::Decode);
        }

        Ok(Self {
            path,
            watermark,
            source,
            dest,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_path_lookup_roundtrip() {
        let private = PrivateKey::generate();
        let public = private.public_key();

        let lookup = PathLookup {
            source: public,
            dest: public,
            from: vec![1, 2, 3],
        };

        let mut buf = Vec::new();
        lookup.wire_encode(&mut buf).unwrap();
        assert_eq!(buf.len(), lookup.wire_size());

        let mut data = buf.as_slice();
        let decoded = PathLookup::wire_decode(&mut data).unwrap();
        assert_eq!(decoded, lookup);
        assert!(data.is_empty());
    }
}
