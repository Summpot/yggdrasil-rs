//! In-band session payload types, matching yggdrasil-go `src/core/types.go`.

/// Dummy session payload (ignored).
pub const SESSION_DUMMY: u8 = 0;
/// Encrypted inner payload is an IPv6 packet (Go `typeSessionTraffic`).
pub const SESSION_TRAFFIC: u8 = 1;
/// Encrypted inner payload is a protocol message (Go `typeSessionProto`).
pub const SESSION_PROTO: u8 = 2;

/// Dummy proto message.
pub const PROTO_DUMMY: u8 = 0;
/// Request the remote node's nodeinfo document.
pub const PROTO_NODEINFO_REQUEST: u8 = 1;
/// Nodeinfo document follows this byte as JSON.
pub const PROTO_NODEINFO_RESPONSE: u8 = 2;
/// Debug protocol messages (Go `typeProtoDebug = 255`).
pub const PROTO_DEBUG: u8 = 255;

/// Debug dummy (ignored).
pub const DEBUG_DUMMY: u8 = 0;
/// Remote getSelf request.
pub const DEBUG_GET_SELF_REQUEST: u8 = 1;
/// Remote getSelf JSON response.
pub const DEBUG_GET_SELF_RESPONSE: u8 = 2;
/// Remote getPeers request.
pub const DEBUG_GET_PEERS_REQUEST: u8 = 3;
/// Remote getPeers concatenated keys.
pub const DEBUG_GET_PEERS_RESPONSE: u8 = 4;
/// Remote getTree request.
pub const DEBUG_GET_TREE_REQUEST: u8 = 5;
/// Remote getTree concatenated keys.
pub const DEBUG_GET_TREE_RESPONSE: u8 = 6;

/// Classification of a decrypted session payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecryptedPayload<'a> {
    Empty,
    /// Protocol bytes after the `SESSION_PROTO` prefix.
    Proto(&'a [u8]),
    /// IPv6 (or other) traffic after stripping `SESSION_TRAFFIC` when present.
    Traffic(&'a [u8]),
    Unknown,
}

/// Split a decrypted session payload into proto vs traffic.
///
/// Accepts Go-style `typeSessionTraffic` / `typeSessionProto` prefixes and
/// legacy Rust payloads that start with the IPv6 version nibble `0x60`.
pub fn classify_decrypted_payload(payload: &[u8]) -> DecryptedPayload<'_> {
    if payload.is_empty() {
        return DecryptedPayload::Empty;
    }
    match payload[0] {
        SESSION_PROTO => DecryptedPayload::Proto(&payload[1..]),
        SESSION_TRAFFIC => DecryptedPayload::Traffic(&payload[1..]),
        0x60 => DecryptedPayload::Traffic(payload),
        _ => DecryptedPayload::Unknown,
    }
}

/// Prepend `SESSION_TRAFFIC` so a TUN IPv6 packet matches Go `Core.WriteTo`.
pub fn wrap_session_traffic(packet: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + packet.len());
    out.push(SESSION_TRAFFIC);
    out.extend_from_slice(packet);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_go_and_legacy_payloads() {
        assert_eq!(
            classify_decrypted_payload(&[SESSION_PROTO, PROTO_NODEINFO_REQUEST]),
            DecryptedPayload::Proto(&[PROTO_NODEINFO_REQUEST])
        );
        assert_eq!(
            classify_decrypted_payload(&[SESSION_TRAFFIC, 0x60, 0x00]),
            DecryptedPayload::Traffic(&[0x60, 0x00])
        );
        assert_eq!(
            classify_decrypted_payload(&[0x60, 0x00, 0x00]),
            DecryptedPayload::Traffic(&[0x60, 0x00, 0x00])
        );
        assert_eq!(classify_decrypted_payload(&[]), DecryptedPayload::Empty);
    }
}
