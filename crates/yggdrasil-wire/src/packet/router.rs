use crate::encoding::*;
use crate::types::WirePacketType;
use yggdrasil_types::{PeerPort, PrivateKey, PublicKey, Signature, WireError, sizes::*};

use super::{WirePacket, decode_key, decode_signature};

/// Router signature request.
/// Sent to request a signature from a peer for the routing protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouterSigReq {
    /// Sequence number
    pub seq: u64,
    /// Random nonce to prevent replay
    pub nonce: u64,
}

impl RouterSigReq {
    /// Create a new signature request.
    pub fn new(seq: u64, nonce: u64) -> Self {
        Self { seq, nonce }
    }

    /// Get the bytes that should be signed.
    pub fn bytes_for_sig(&self, node: &PublicKey, parent: &PublicKey) -> Vec<u8> {
        let mut out = Vec::with_capacity(PUBLIC_KEY_SIZE * 2 + 16);
        out.extend_from_slice(node.as_bytes());
        out.extend_from_slice(parent.as_bytes());
        self.encode_fields(&mut out);
        out
    }

    fn encode_fields(&self, out: &mut Vec<u8>) {
        encode_varint(out, self.seq);
        encode_varint(out, self.nonce);
    }
}

impl WirePacket for RouterSigReq {
    const TYPE: WirePacketType = WirePacketType::ProtoSigReq;
}

impl WireEncode for RouterSigReq {
    fn wire_size(&self) -> usize {
        varint_size(self.seq) + varint_size(self.nonce)
    }

    fn wire_encode(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        self.encode_fields(out);
        Ok(())
    }
}

impl WireDecode for RouterSigReq {
    fn wire_decode(data: &mut &[u8]) -> Result<Self, WireError> {
        let seq = chop_varint(data).ok_or(WireError::Decode)?;
        let nonce = chop_varint(data).ok_or(WireError::Decode)?;
        Ok(Self { seq, nonce })
    }
}

/// Router signature response.
/// Response to a signature request, includes the port assignment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouterSigRes {
    /// The request this is responding to
    pub req: RouterSigReq,
    /// Assigned port number
    pub port: PeerPort,
    /// Parent's signature
    pub psig: Signature,
}

impl RouterSigRes {
    /// Sign for the requesting node with the parent key, in wire order.
    pub fn signed(
        req: RouterSigReq,
        port: PeerPort,
        node: &PublicKey,
        parent: &PrivateKey,
    ) -> Self {
        let mut response = Self {
            req,
            port,
            psig: Signature::default(),
        };
        response.psig = parent.sign(&response.bytes_for_sig(node, &parent.public_key()));
        response
    }

    /// Check if this response is valid for the given node and parent.
    pub fn check(&self, node: &PublicKey, parent: &PublicKey) -> bool {
        self.check_signatures(node, parent, None)
    }

    fn check_signatures(
        &self,
        node: &PublicKey,
        parent: &PublicKey,
        node_sig: Option<&Signature>,
    ) -> bool {
        // Only a self-rooted node can use the reserved port.
        if self.port == 0 && node != parent {
            return false;
        }
        let msg = self.bytes_for_sig(node, parent);
        node_sig.is_none_or(|sig| node.verify(&msg, sig)) && parent.verify(&msg, &self.psig)
    }

    /// Get the bytes that should be signed (includes port).
    pub fn bytes_for_sig(&self, node: &PublicKey, parent: &PublicKey) -> Vec<u8> {
        let mut out = self.req.bytes_for_sig(node, parent);
        encode_varint(&mut out, self.port);
        out
    }
}

impl WirePacket for RouterSigRes {
    const TYPE: WirePacketType = WirePacketType::ProtoSigRes;
}

impl WireEncode for RouterSigRes {
    fn wire_size(&self) -> usize {
        self.req.wire_size() + varint_size(self.port) + SIGNATURE_SIZE
    }

    fn wire_encode(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        self.req.wire_encode(out)?;
        encode_varint(out, self.port);
        out.extend_from_slice(self.psig.as_bytes());
        Ok(())
    }
}

impl WireDecode for RouterSigRes {
    fn wire_decode(data: &mut &[u8]) -> Result<Self, WireError> {
        let req = RouterSigReq::wire_decode(data)?;
        let port = chop_varint(data).ok_or(WireError::Decode)?;
        let psig = decode_signature(data)?;
        Ok(Self { req, port, psig })
    }
}

/// Router announcement.
/// Announces routing information to peers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouterAnnounce {
    /// Public key of the announcing node
    pub key: PublicKey,
    /// Parent node's public key
    pub parent: PublicKey,
    /// Signature response data
    pub sig_res: RouterSigRes,
    /// Node's signature
    pub sig: Signature,
}

impl RouterAnnounce {
    /// Check if this announcement is valid.
    pub fn check(&self) -> bool {
        self.sig_res
            .check_signatures(&self.key, &self.parent, Some(&self.sig))
    }
}

impl WirePacket for RouterAnnounce {
    const TYPE: WirePacketType = WirePacketType::ProtoAnnounce;
}

impl WireEncode for RouterAnnounce {
    fn wire_size(&self) -> usize {
        PUBLIC_KEY_SIZE + PUBLIC_KEY_SIZE + self.sig_res.wire_size() + SIGNATURE_SIZE
    }

    fn wire_encode(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        out.extend_from_slice(self.key.as_bytes());
        out.extend_from_slice(self.parent.as_bytes());
        self.sig_res.wire_encode(out)?;
        out.extend_from_slice(self.sig.as_bytes());
        Ok(())
    }
}

impl WireDecode for RouterAnnounce {
    fn wire_decode(data: &mut &[u8]) -> Result<Self, WireError> {
        let key = decode_key(data)?;
        let parent = decode_key(data)?;
        let sig_res = RouterSigRes::wire_decode(data)?;
        let sig = decode_signature(data)?;

        Ok(Self {
            key,
            parent,
            sig_res,
            sig,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_router_sig_req_roundtrip() {
        let req = RouterSigReq::new(123, 456);

        let mut buf = Vec::new();
        req.wire_encode(&mut buf).unwrap();
        assert_eq!(buf.len(), req.wire_size());

        let mut data = buf.as_slice();
        let decoded = RouterSigReq::wire_decode(&mut data).unwrap();
        assert_eq!(decoded, req);
        assert!(data.is_empty());
    }
}
