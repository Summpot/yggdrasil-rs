//! Session encryption layer for the Yggdrasil network.
//!
//! This crate implements encrypted sessions between nodes using a double-ratchet
//! inspired protocol with NaCl box encryption.

mod buffer;
mod group;
mod info;
mod init;
mod manager;

pub use buffer::SessionBuffer;
pub use group::GroupAuth;
pub use info::SessionInfo;
pub use init::{SessionAck, SessionInit};
pub use manager::{HandleResult, SessionManager, SessionStats, WriteResult};

use std::time::Duration;
use yggdrasil_types::sizes::{BOX_OVERHEAD, BOX_PUBLIC_KEY_SIZE, SIGNATURE_SIZE};
use yggdrasil_wire::SessionPacketType;

/// Session timeout duration.
pub const SESSION_TIMEOUT: Duration = Duration::from_secs(60);

/// Minimum traffic overhead for session messages.
pub const SESSION_TRAFFIC_OVERHEAD_MIN: usize = 1 + 3 + BOX_OVERHEAD + BOX_PUBLIC_KEY_SIZE;

/// Maximum traffic overhead for session messages.
pub const SESSION_TRAFFIC_OVERHEAD: usize = SESSION_TRAFFIC_OVERHEAD_MIN + 9 + 9 + 9;

const INIT_PAYLOAD_SIZE: usize = SIGNATURE_SIZE + 2 * BOX_PUBLIC_KEY_SIZE + 2 * size_of::<u64>();

/// Size of session init messages.
pub const SESSION_INIT_SIZE: usize = 1 + BOX_PUBLIC_KEY_SIZE + BOX_OVERHEAD + INIT_PAYLOAD_SIZE;

/// Size of session ack messages.
pub const SESSION_ACK_SIZE: usize = SESSION_INIT_SIZE;

/// Session message types. Keep the public session enum distinct for downstream
/// implementations, with the wire crate defining the numeric tags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SessionType {
    /// Dummy message (ignored).
    Dummy = SessionPacketType::Dummy as u8,
    /// Session initialization message.
    Init = SessionPacketType::Init as u8,
    /// Session acknowledgment message.
    Ack = SessionPacketType::Ack as u8,
    /// Encrypted traffic.
    Traffic = SessionPacketType::Traffic as u8,
}

impl SessionType {
    /// Parse a session type from a byte.
    pub fn from_byte(b: u8) -> Option<Self> {
        Some(match SessionPacketType::try_from(b).ok()? {
            SessionPacketType::Dummy => Self::Dummy,
            SessionPacketType::Init => Self::Init,
            SessionPacketType::Ack => Self::Ack,
            SessionPacketType::Traffic => Self::Traffic,
        })
    }
}
