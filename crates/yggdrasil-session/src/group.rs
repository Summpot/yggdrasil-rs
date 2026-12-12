//! Group password authentication for session handshakes.
//!
//! When set, session init/ack signatures are taken over
//! `SHA256("ironwood/encrypted\x00" || password) || message` so that
//! only nodes with the same `GroupPassword` can complete a session.
//! The on-wire packet format is unchanged.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Domain-separated group password used in session handshake signatures.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct GroupAuth {
    secret: Option<Zeroizing<[u8; 32]>>,
}

impl GroupAuth {
    /// Create group authentication from a configuration password.
    ///
    /// An empty password disables group authentication and remains
    /// compatible with public testnet nodes.
    pub fn new(password: &str) -> Self {
        if password.is_empty() {
            return Self { secret: None };
        }

        let mut hasher = Sha256::new();
        hasher.update(b"ironwood/encrypted\x00");
        hasher.update(password.as_bytes());
        Self {
            secret: Some(Zeroizing::new(hasher.finalize().into())),
        }
    }

    /// Whether a group password is in use.
    pub fn is_enabled(&self) -> bool {
        self.secret.is_some()
    }

    /// Signature preimage bytes, or an empty slice when disabled.
    pub fn preimage(&self) -> &[u8] {
        self.secret.as_ref().map(|s| s.as_slice()).unwrap_or(&[])
    }
}

impl std::fmt::Debug for GroupAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupAuth")
            .field("enabled", &self.is_enabled())
            .finish_non_exhaustive()
    }
}
