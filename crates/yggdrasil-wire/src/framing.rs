//! Wire protocol framing.
//!
//! Implements length-prefixed framing matching the Go implementation:
//! - Outgoing: varint(1 + payload_len) + packet_type + payload
//! - Incoming: read varint length, then read exact bytes

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::encoding::{VarintDecoder, encode_varint, varint_size};
use crate::types::WirePacketType;
use yggdrasil_types::WireError;

/// Maximum message size (64KB by default, matching Go).
pub const MAX_MESSAGE_SIZE: u64 = 64 * 1024;

/// A framed packet with its type and payload.
#[derive(Debug, Clone)]
pub struct FramedPacket {
    /// The packet type.
    pub packet_type: WirePacketType,
    /// The payload (excluding the packet type byte).
    pub payload: Vec<u8>,
}

impl FramedPacket {
    /// Create a new framed packet.
    pub fn new(packet_type: WirePacketType, payload: Vec<u8>) -> Self {
        Self {
            packet_type,
            payload,
        }
    }
}

/// Read a single framed packet from a stream.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<FramedPacket, WireError> {
    // Read the length prefix (varint)
    let length = read_varint(reader).await?;

    if !(1..=MAX_MESSAGE_SIZE).contains(&length) {
        return Err(WireError::Decode);
    }

    // Read the full message
    let mut buf = vec![0u8; length as usize];
    reader
        .read_exact(&mut buf)
        .await
        .map_err(|_| WireError::Decode)?;

    // Consume the entire frame even when the tag is invalid.
    let packet_type = WirePacketType::try_from(buf.remove(0)).map_err(|_| WireError::Decode)?;
    Ok(FramedPacket::new(packet_type, buf))
}

/// Write a framed packet to a stream.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    packet: &FramedPacket,
) -> Result<(), WireError> {
    write_frame_with_payload(writer, packet.packet_type, &packet.payload).await
}

/// Write a framed packet with pre-encoded payload.
pub async fn write_frame_with_payload<W: AsyncWrite + Unpin>(
    writer: &mut W,
    packet_type: WirePacketType,
    payload: &[u8],
) -> Result<(), WireError> {
    // Calculate the message size (packet type byte + payload)
    let message_size = 1 + payload.len();

    // Build the frame: length prefix + packet type + payload
    let mut frame = Vec::with_capacity(varint_size(message_size as u64) + message_size);
    encode_varint(&mut frame, message_size as u64);
    frame.push(packet_type.into());
    frame.extend_from_slice(payload);

    writer
        .write_all(&frame)
        .await
        .map_err(|_| WireError::Encode)?;

    Ok(())
}

/// Read a varint from a stream.
async fn read_varint<R: AsyncRead + Unpin>(reader: &mut R) -> Result<u64, WireError> {
    let mut decoder = VarintDecoder::default();
    loop {
        let byte = reader.read_u8().await.map_err(|_| WireError::Decode)?;
        if let Some(value) = decoder.push(byte)? {
            return Ok(value);
        }
    }
}

/// Flush the writer.
pub async fn flush_writer<W: AsyncWrite + Unpin>(writer: &mut W) -> Result<(), WireError> {
    writer.flush().await.map_err(|_| WireError::Encode)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[tokio::test]
    async fn test_frame_roundtrip() {
        let packet = FramedPacket::new(WirePacketType::KeepAlive, vec![1, 2, 3, 4, 5]);

        // Write the frame
        let mut buf = Vec::new();
        let mut writer = Cursor::new(&mut buf);
        write_frame(&mut writer, &packet).await.unwrap();

        // Read it back
        let mut reader = Cursor::new(&buf);
        let decoded = read_frame(&mut reader).await.unwrap();

        assert_eq!(decoded.packet_type, packet.packet_type);
        assert_eq!(decoded.payload, packet.payload);
    }

    #[tokio::test]
    async fn test_read_varint() {
        // Test single byte varints
        let mut reader = Cursor::new(vec![0x00]);
        assert_eq!(read_varint(&mut reader).await.unwrap(), 0);

        let mut reader = Cursor::new(vec![0x7F]);
        assert_eq!(read_varint(&mut reader).await.unwrap(), 127);

        // Test two byte varints
        let mut reader = Cursor::new(vec![0x80, 0x01]);
        assert_eq!(read_varint(&mut reader).await.unwrap(), 128);

        let mut reader = Cursor::new(vec![0xFF, 0x01]);
        assert_eq!(read_varint(&mut reader).await.unwrap(), 255);
    }

    #[tokio::test]
    async fn writers_match_the_wire_layout_at_length_boundaries() {
        for len in [0, 1, 126, 127, 128, 16383, MAX_MESSAGE_SIZE as usize - 1] {
            let packet = FramedPacket::new(WirePacketType::Traffic, vec![0xa5; len]);
            let mut owned = Vec::new();
            write_frame(&mut owned, &packet).await.unwrap();
            let mut borrowed = Vec::new();
            write_frame_with_payload(&mut borrowed, packet.packet_type, &packet.payload)
                .await
                .unwrap();
            assert_eq!(owned, borrowed);
            let mut expected = Vec::new();
            encode_varint(&mut expected, len as u64 + 1);
            expected.push(9);
            assert!(owned.starts_with(&expected));
            assert_eq!(&owned[expected.len()..], &packet.payload);
            let mut reader = owned.as_slice();
            let decoded = read_frame(&mut reader).await.unwrap();
            assert_eq!(decoded.payload, packet.payload);
            assert!(reader.is_empty());
        }
    }

    #[tokio::test]
    async fn frames_reject_bad_lengths_unknown_tags_and_truncation() {
        for mut frame in [&[0][..], &[1, 10], &[2, 1], &[0x80], &[0xff; 11]] {
            assert!(read_frame(&mut frame).await.is_err());
        }
        let mut oversized = Vec::new();
        encode_varint(&mut oversized, MAX_MESSAGE_SIZE + 1);
        oversized.push(9);
        let mut reader = oversized.as_slice();
        assert!(read_frame(&mut reader).await.is_err());
        assert_eq!(reader, &[9]); // Reject before reading the body.
    }

    #[tokio::test]
    async fn streamed_and_buffered_varints_agree_on_bytes_consumed() {
        for value in [0, 1, 127, 128, 16383, 16384, u64::MAX] {
            let mut data = Vec::new();
            let size = encode_varint(&mut data, value);
            data.push(42);
            for len in 0..size {
                assert!(crate::decode_varint(&data[..len]).is_err());
                assert!(read_varint(&mut &data[..len]).await.is_err());
            }
            assert_eq!(crate::decode_varint(&data).unwrap(), (value, size));
            let mut reader = data.as_slice();
            assert_eq!(read_varint(&mut reader).await.unwrap(), value);
            assert_eq!(reader, &[42]);
        }
    }
}
