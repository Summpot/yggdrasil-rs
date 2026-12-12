//! Handshake protocol implementation.
//!
//! This module implements the version metadata exchange protocol
//! that occurs when two Yggdrasil nodes connect. The handshake
//! exchanges public keys and version information.
//!
//! Wire format (matching yggdrasil-go):
//! - 4 bytes: "meta" preamble
//! - 2 bytes: payload length (big-endian)
//! - payload: TLV-encoded fields
//! - 64 bytes: Ed25519 signature over BLAKE2b hash of public key with password

use std::io;

use bytes::{Buf, BufMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tracing::trace;
use yggdrasil_types::sizes::{PUBLIC_KEY_SIZE, SIGNATURE_SIZE};
use yggdrasil_types::{PrivateKey, PublicKey, Signature};
pub use yggdrasil_wire::peering::{PROTOCOL_VERSION_MAJOR, PROTOCOL_VERSION_MINOR};
use yggdrasil_wire::peering::{compatible, peering_digest};

/// TLV field types (matching yggdrasil-go).
const META_VERSION_MAJOR: u16 = 0;
const META_VERSION_MINOR: u16 = 1;
const META_PUBLIC_KEY: u16 = 2;
const META_PRIORITY: u16 = 3;

/// Handshake errors.
#[derive(Debug, thiserror::Error)]
pub enum HandshakeError {
    #[error("IO error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid preamble, remote side is not Yggdrasil")]
    InvalidPreamble,
    #[error("invalid handshake length, possible version mismatch")]
    InvalidLength,
    #[error("invalid password supplied, check your config")]
    InvalidPassword,
    #[error("password does not match remote side")]
    IncorrectPassword,
    #[error("hash failure")]
    HashFailure,
    #[error("connection to self")]
    ConnectionToSelf,
    #[error(
        "version mismatch: local {local_major}.{local_minor}, remote {remote_major}.{remote_minor}"
    )]
    VersionMismatch {
        local_major: u16,
        local_minor: u16,
        remote_major: u16,
        remote_minor: u16,
    },
    #[error("public key not in allowed list")]
    PublicKeyNotAllowed,
    #[error("invalid public key")]
    InvalidPublicKey,
}

/// Version metadata exchanged during handshake.
#[derive(Debug, Clone)]
pub struct VersionMetadata {
    /// Protocol major version.
    pub major_version: u16,
    /// Protocol minor version.
    pub minor_version: u16,
    /// Node's public key.
    pub public_key: PublicKey,
    /// Connection priority.
    pub priority: u8,
}

impl Default for VersionMetadata {
    fn default() -> Self {
        Self {
            major_version: PROTOCOL_VERSION_MAJOR,
            minor_version: PROTOCOL_VERSION_MINOR,
            public_key: PublicKey::default(),
            priority: 0,
        }
    }
}

impl VersionMetadata {
    /// Create base metadata with current protocol version.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create metadata with the given public key.
    pub fn with_key(public_key: PublicKey, priority: u8) -> Self {
        Self {
            public_key,
            priority,
            ..Self::default()
        }
    }

    /// Encode the metadata into wire format.
    ///
    /// Format:
    /// - 4 bytes: "meta"
    /// - 2 bytes: payload length (big-endian)
    /// - TLV fields
    /// - 64 bytes: Ed25519 signature
    pub fn encode(
        &self,
        private_key: &PrivateKey,
        password: &[u8],
    ) -> Result<Vec<u8>, HandshakeError> {
        trace!(
            major = self.major_version,
            minor = self.minor_version,
            priority = self.priority,
            public_key = %hex::encode(self.public_key.as_bytes()),
            "Encoding handshake metadata"
        );

        let mut buf = Vec::with_capacity(128);

        buf.extend_from_slice(b"meta");
        buf.put_u16(0); // Fill in the payload length after signing.
        for (tag, value) in [
            (
                META_VERSION_MAJOR,
                self.major_version.to_be_bytes().as_slice(),
            ),
            (META_VERSION_MINOR, &self.minor_version.to_be_bytes()),
            (META_PUBLIC_KEY, self.public_key.as_bytes()),
            (META_PRIORITY, &[self.priority]),
        ] {
            buf.put_u16(tag);
            buf.put_u16(u16::try_from(value.len()).map_err(|_| HandshakeError::InvalidLength)?);
            buf.extend_from_slice(value);
        }

        let hash = peering_digest(password, self.public_key.as_bytes());
        let signature = private_key.sign(&hash);
        buf.extend_from_slice(signature.as_bytes());

        // Fill in the length (everything after the 6-byte header)
        let payload_len =
            u16::try_from(buf.len() - 6).map_err(|_| HandshakeError::InvalidLength)?;
        buf[4..6].copy_from_slice(&payload_len.to_be_bytes());

        trace!(
            len = buf.len(),
            payload_len = payload_len,
            "Encoded handshake packet"
        );

        Ok(buf)
    }

    /// Decode metadata from a stream.
    pub async fn decode<R: AsyncRead + Unpin>(
        reader: &mut R,
        password: &[u8],
    ) -> Result<Self, HandshakeError> {
        trace!("Waiting to decode handshake metadata");

        // Read header (4 bytes preamble + 2 bytes length)
        let mut header = [0u8; 6];
        reader.read_exact(&mut header).await?;

        trace!(
            header_hex = %hex::encode(header),
            "Received handshake header"
        );

        // Check preamble
        if &header[0..4] != b"meta" {
            trace!(preamble = %String::from_utf8_lossy(&header[0..4]), "Invalid preamble");
            return Err(HandshakeError::InvalidPreamble);
        }

        // Get payload length
        let payload_len = u16::from_be_bytes([header[4], header[5]]) as usize;
        if payload_len < SIGNATURE_SIZE {
            return Err(HandshakeError::InvalidLength);
        }

        // Read payload
        let mut payload = vec![0u8; payload_len];
        reader.read_exact(&mut payload).await?;

        trace!(payload_len = payload_len, "Received handshake payload");

        let (fields, signature) = payload
            .split_last_chunk::<SIGNATURE_SIZE>()
            .ok_or(HandshakeError::InvalidLength)?;
        let signature = Signature::from_bytes(signature);
        let metadata = Self::parse_fields(fields)?;

        // Verify signature
        let hash = peering_digest(password, metadata.public_key.as_bytes());
        if !metadata.public_key.verify(&hash, &signature) {
            trace!(
                public_key = %hex::encode(metadata.public_key.as_bytes()),
                "Signature verification failed - incorrect password or corrupted data"
            );
            return Err(HandshakeError::IncorrectPassword);
        }

        trace!(
            major = metadata.major_version,
            minor = metadata.minor_version,
            priority = metadata.priority,
            public_key = %hex::encode(metadata.public_key.as_bytes()),
            "Decoded handshake metadata successfully"
        );

        Ok(metadata)
    }

    // Default versions and priority are valid when omitted, but the default
    // key is never an identity. Only a validated key may reach verification.
    fn parse_fields(mut fields: &[u8]) -> Result<Self, HandshakeError> {
        let Self {
            mut major_version,
            mut minor_version,
            mut priority,
            ..
        } = Self::default();
        let mut public_key = None;
        while fields.len() >= 4 {
            let tag = fields.get_u16();
            let len = fields.get_u16() as usize;
            let Some((mut value, rest)) = fields.split_at_checked(len) else {
                break;
            };
            fields = rest;
            match tag {
                META_VERSION_MAJOR if value.len() >= 2 => major_version = value.get_u16(),
                META_VERSION_MINOR if value.len() >= 2 => minor_version = value.get_u16(),
                META_PRIORITY if !value.is_empty() => priority = value[0],
                META_PUBLIC_KEY => {
                    let Some(bytes) = value.first_chunk::<PUBLIC_KEY_SIZE>() else {
                        continue;
                    };
                    let key = PublicKey::from(*bytes);
                    if !key.is_valid() {
                        return Err(HandshakeError::InvalidPublicKey);
                    }
                    public_key = Some(key);
                }
                _ => {} // Preserve unknown extensions and short optional fields.
            }
        }
        Ok(Self {
            major_version,
            minor_version,
            priority,
            // Keep the existing authentication error for a missing field.
            public_key: public_key.ok_or(HandshakeError::IncorrectPassword)?,
        })
    }

    /// Check if this metadata is compatible with local version.
    pub fn check(&self) -> bool {
        compatible(self.major_version, self.minor_version)
    }
}

/// Perform a handshake over a connection.
///
/// This sends our metadata and receives the remote's metadata.
pub async fn perform_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    our_private_key: &PrivateKey,
    priority: u8,
    password: &[u8],
) -> Result<VersionMetadata, HandshakeError> {
    let our_public_key = our_private_key.public_key();

    trace!(
        our_public_key = %hex::encode(our_public_key.as_bytes()),
        priority = priority,
        "Starting handshake"
    );

    // Create our metadata
    let our_metadata = VersionMetadata::with_key(our_public_key, priority);

    // Encode and send our metadata
    let our_bytes = our_metadata.encode(our_private_key, password)?;
    trace!(len = our_bytes.len(), "Sending handshake data");
    stream.write_all(&our_bytes).await?;
    stream.flush().await?;
    trace!("Handshake data sent, waiting for remote metadata");

    // Receive and decode remote metadata
    let remote_metadata = VersionMetadata::decode(stream, password).await?;
    trace!(
        remote_public_key = %hex::encode(remote_metadata.public_key.as_bytes()),
        "Received remote metadata"
    );

    // Check version compatibility
    if !remote_metadata.check() {
        return Err(HandshakeError::VersionMismatch {
            local_major: PROTOCOL_VERSION_MAJOR,
            local_minor: PROTOCOL_VERSION_MINOR,
            remote_major: remote_metadata.major_version,
            remote_minor: remote_metadata.minor_version,
        });
    }

    // Check if connecting to self
    if remote_metadata.public_key == our_public_key {
        return Err(HandshakeError::ConnectionToSelf);
    }

    Ok(remote_metadata)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn test_handshake_roundtrip() {
        let key_a = PrivateKey::generate();
        let key_b = PrivateKey::generate();
        let password = b"test_password";

        // Clone public keys before moving private keys into async blocks
        let pub_a = key_a.public_key();
        let pub_b = key_b.public_key();

        let (mut stream_a, mut stream_b) = duplex(1024);

        // Spawn both sides of the handshake
        let handle_a =
            tokio::spawn(
                async move { perform_handshake(&mut stream_a, &key_a, 0, password).await },
            );

        let handle_b =
            tokio::spawn(
                async move { perform_handshake(&mut stream_b, &key_b, 1, password).await },
            );

        let (result_a, result_b) = tokio::join!(handle_a, handle_b);

        let meta_a = result_a.unwrap().unwrap();
        let meta_b = result_b.unwrap().unwrap();

        // A should have received B's key
        assert_eq!(meta_a.public_key, pub_b);
        // B should have received A's key
        assert_eq!(meta_b.public_key, pub_a);
    }

    #[tokio::test]
    async fn test_handshake_password_mismatch() {
        let key_a = PrivateKey::generate();
        let key_b = PrivateKey::generate();

        let (mut stream_a, mut stream_b) = duplex(1024);

        // A uses one password
        let handle_a = tokio::spawn(async move {
            perform_handshake(&mut stream_a, &key_a, 0, b"password_a").await
        });

        // B uses different password
        let handle_b = tokio::spawn(async move {
            perform_handshake(&mut stream_b, &key_b, 0, b"password_b").await
        });

        let (result_a, result_b) = tokio::join!(handle_a, handle_b);

        // At least one should fail with incorrect password
        assert!(result_a.unwrap().is_err() || result_b.unwrap().is_err());
    }

    #[test]
    fn metadata_preserves_the_signed_peering_digest() {
        let key = PrivateKey::from_bytes(
            &hex::decode(concat!(
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            ))
            .unwrap(),
        )
        .unwrap();
        let digest = hex::decode(concat!(
            "6e15700cdecca5b9288a158a5d19edd3ef21c38d5d6f59851f687ebe4731a314",
            "f1b6fd8bf25fdca62f1ff2309f57cde19622734a974c176a14c45f4a350b3178",
        ))
        .unwrap();
        let mut meta = VersionMetadata::with_key(key.public_key(), 7);
        assert_eq!((meta.major_version, meta.minor_version), (0, 5));
        let bytes = meta.encode(&key, b"test").unwrap();
        assert_eq!(&bytes[..6], b"meta\x00\x75");
        assert_eq!(
            hex::encode(&bytes[6..bytes.len() - SIGNATURE_SIZE]),
            concat!(
                "00000002000000010002000500020020",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                "0003000107"
            )
        );
        assert_eq!(&bytes[bytes.len() - 64..], key.sign(&digest).as_bytes());
        meta.minor_version += 1;
        assert!(!meta.check());
    }

    #[tokio::test]
    async fn metadata_requires_a_complete_identity_and_tolerates_extensions() {
        let key = PrivateKey::generate();
        let meta = VersionMetadata::with_key(key.public_key(), 7);
        let bytes = meta.encode(&key, b"test").unwrap();
        let sig = &bytes[bytes.len() - SIGNATURE_SIZE..];
        let decode = async |fields: &[u8]| {
            let len = ((fields.len() + sig.len()) as u16).to_be_bytes();
            let payload = [b"meta".as_slice(), &len, fields, sig].concat();
            VersionMetadata::decode(&mut &payload[..], b"test").await
        };

        for fields in [b"".as_slice(), &[0, 2, 0, 1, 0], &[0, 2, 0, 32, 0]] {
            assert!(matches!(
                decode(fields).await,
                Err(HandshakeError::IncorrectPassword)
            ));
        }
        let public = [b"\0\x02\0\x20".as_slice(), key.public_key().as_bytes()].concat();
        let invalid = [b"\0\x02\0\x20".as_slice(), &[0; PUBLIC_KEY_SIZE], &public].concat();
        assert!(matches!(
            decode(&invalid).await,
            Err(HandshakeError::InvalidPublicKey)
        ));

        // Unknown fields and a partial extension do not change the accepted identity.
        let extended = [
            b"\0\x20\0\x01A".as_slice(),
            &public,
            b"\0\x03\0\x02\x07Z\0\x11\0\x10",
        ]
        .concat();
        let parsed = decode(&extended).await.unwrap();
        assert_eq!(parsed.public_key, key.public_key());
        assert_eq!(parsed.priority, 7);
        assert!(parsed.check());
    }
}
