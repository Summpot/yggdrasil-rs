//! Session manager for handling multiple sessions.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use parking_lot::RwLock;
use yggdrasil_crypto::box_crypto::{self, BoxPriv};
use yggdrasil_types::{PublicKey, SecretKey, WireError};

use crate::{GroupAuth, SESSION_TIMEOUT, SessionBuffer, SessionInfo, SessionInit};

mod incoming;
#[cfg(test)]
mod tests;

/// Snapshot of an active session for introspection.
#[derive(Debug, Clone)]
pub struct SessionStats {
    pub peer: PublicKey,
    pub since: Instant,
    pub last_activity: Instant,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

type Session = Arc<RwLock<SessionInfo>>;

// A peer has either a single replaceable message or an active session.
// The map lock protects promotion. Established peers have independent locks.
enum PeerSession {
    Pending(Box<Pending>),
    Active(Session),
}

impl PeerSession {
    fn holds(&self, session: &Session) -> bool {
        matches!(self, Self::Active(current) if Arc::ptr_eq(session, current))
    }
}

// Retries share one Init until its keys expire. A write close to that
// deadline still deserves a full timeout to receive the corresponding Ack.
struct Pending {
    buffer: SessionBuffer,
    last_write: Instant,
}

impl Pending {
    fn new() -> Self {
        let (current_pub, current_priv) = box_crypto::generate_keypair();
        let (next_pub, next_priv) = box_crypto::generate_keypair();
        let buffer = SessionBuffer::new(current_pub, current_priv, next_pub, next_priv);
        Self {
            last_write: buffer.created_at,
            buffer,
        }
    }

    fn write(&mut self, msg: Vec<u8>) -> SessionInit {
        // Lost Acks leave the receiver rejecting our old sequence forever.
        if self.buffer.is_expired(SESSION_TIMEOUT) {
            *self = Self::new();
        }
        self.last_write = Instant::now();
        self.buffer.data = Some(msg);
        self.buffer.init.clone()
    }
}

/// Manages pending and established sessions by peer public key.
pub struct SessionManager {
    /// Our ed25519 secret key.
    secret_ed: SecretKey,
    /// Our box secret key (derived from ed25519).
    secret_box: BoxPriv,
    peers: RwLock<HashMap<PublicKey, PeerSession>>,
    /// Optional group password folded into handshake signatures.
    group_auth: GroupAuth,
}

impl SessionManager {
    /// Create a new session manager with no group password.
    pub fn new(secret_ed: SecretKey) -> Self {
        Self::with_group_password(secret_ed, "")
    }

    /// Create a session manager that only completes handshakes with peers
    /// configured with the same group password.
    pub fn with_group_password(secret_ed: SecretKey, password: &str) -> Self {
        let secret_box = yggdrasil_crypto::conversion::ed_to_curve25519_secret(&secret_ed);
        Self {
            secret_ed,
            secret_box,
            peers: RwLock::new(HashMap::new()),
            group_auth: GroupAuth::new(password),
        }
    }

    /// Get an established session for a peer.
    pub fn get_session(&self, peer: &PublicKey) -> Option<Arc<RwLock<SessionInfo>>> {
        match self.peers.read().get(peer)? {
            PeerSession::Active(session) => Some(Arc::clone(session)),
            PeerSession::Pending(_) => None,
        }
    }

    /// Whether an outbound handshake is waiting for a reply from this peer.
    pub fn is_pending(&self, peer: &PublicKey) -> bool {
        matches!(self.peers.read().get(peer), Some(PeerSession::Pending(_)))
    }

    /// Get or create a session from an init message.
    pub fn session_for_init(
        &self,
        pub_key: &PublicKey,
        init: &SessionInit,
    ) -> (Arc<RwLock<SessionInfo>>, Option<SessionBuffer>) {
        let mut peers = self.peers.write();
        if let Some(PeerSession::Active(session)) = peers.get(pub_key) {
            return (Arc::clone(session), None);
        }
        Self::promote(&mut peers, pub_key, init)
    }

    fn promote(
        peers: &mut HashMap<PublicKey, PeerSession>,
        pub_key: &PublicKey,
        init: &SessionInit,
    ) -> (Session, Option<SessionBuffer>) {
        let buffer = match peers.remove(pub_key) {
            Some(PeerSession::Pending(pending)) => Some(pending.buffer),
            _ => None,
        };
        let info =
            SessionInfo::with_buffer(*pub_key, init.current, init.next, init.seq, buffer.as_ref());
        let session = Arc::new(RwLock::new(info));
        peers.insert(*pub_key, PeerSession::Active(Arc::clone(&session)));
        (session, buffer)
    }

    // Never wait for an existing session under the map lock. Cleanup may
    // retire it while we're waiting, so recheck identity before using it.
    fn with_active<T>(
        &self,
        key: &PublicKey,
        update: impl FnOnce(&mut SessionInfo) -> T,
    ) -> Option<T> {
        while let Some(session) = self.get_session(key) {
            let mut info = session.write();
            if self
                .peers
                .read()
                .get(key)
                .is_some_and(|peer| peer.holds(&session))
            {
                return Some(update(&mut info));
            }
        }
        None
    }

    fn with_session_for_init(
        &self,
        key: &PublicKey,
        init: &SessionInit,
        on_accept: impl Fn(&SessionInfo, Option<Vec<u8>>, bool) -> HandleResult,
    ) -> HandleResult {
        // Zero cannot advance any unsigned sequence. Reject before taking a
        // pending message or installing a session with a wrapped predecessor.
        if init.seq == 0 {
            return HandleResult::Ignored;
        }
        // Init and Ack authenticate the same update. Only an accepted
        // sequence can release data or trigger a reply.
        let update = |info: &mut SessionInfo, data, fresh_keys| {
            if !info.handle_init(init) {
                return HandleResult::Ignored;
            }
            on_accept(info, data, fresh_keys)
        };
        loop {
            if let Some(result) = self.with_active(key, |info| update(info, None, false)) {
                return result;
            }
            let mut peers = self.peers.write();
            if matches!(peers.get(key), Some(PeerSession::Active(_))) {
                continue;
            }
            // Finish the first update under the map lock. No one can hold
            // this new session yet, and a competing Ack cannot steal its data.
            let (session, buffer) = Self::promote(&mut peers, key, init);
            let fresh_keys = buffer.is_none();
            return update(
                &mut session.write(),
                buffer.and_then(|buf| buf.data),
                fresh_keys,
            );
        }
    }

    /// Encrypt and send data to a peer.
    pub fn write_to(&self, to_key: PublicKey, msg: Vec<u8>) -> WriteResult {
        loop {
            if let Some(result) =
                self.with_active(&to_key, |info| Self::encrypt_traffic(to_key, info, &msg))
            {
                return result;
            }
            let mut peers = self.peers.write();
            let PeerSession::Pending(buf) = peers
                .entry(to_key)
                .or_insert_with(|| PeerSession::Pending(Box::new(Pending::new())))
            else {
                // A concurrent handshake completed while acquiring the map.
                continue;
            };
            tracing::debug!(
                dest = %hex::encode(&to_key.as_bytes()[..8]),
                msg_len = msg.len(),
                "Session: No session exists, buffering and sending Init"
            );
            return WriteResult::NeedInit {
                dest: to_key,
                init: buf.write(msg),
            };
        }
    }

    fn encrypt_traffic(to_key: PublicKey, info: &mut SessionInfo, msg: &[u8]) -> WriteResult {
        tracing::debug!(
            dest = %hex::encode(&to_key.as_bytes()[..8]),
            msg_len = msg.len(),
            send_nonce = info.send_nonce,
            "Session: Encrypting traffic with existing session"
        );
        let data = info.encrypt_traffic(msg);
        tracing::debug!(
            dest = %hex::encode(&to_key.as_bytes()[..8]),
            encrypted_len = data.len(),
            "Session: Traffic encrypted successfully"
        );
        WriteResult::Send { data }
    }

    fn active_sessions(&self) -> Vec<(PublicKey, Session)> {
        self.peers
            .read()
            .iter()
            .filter_map(|(key, state)| match state {
                PeerSession::Active(session) => Some((*key, Arc::clone(session))),
                PeerSession::Pending(_) => None,
            })
            .collect()
    }

    /// Return a snapshot of all active sessions for observability.
    pub fn list_sessions(&self) -> Vec<SessionStats> {
        self.active_sessions()
            .into_iter()
            .map(|(peer, session)| {
                let info = session.read();
                SessionStats {
                    peer,
                    since: info.since,
                    last_activity: info.last_activity,
                    rx_bytes: info.rx,
                    tx_bytes: info.tx,
                }
            })
            .collect()
    }

    /// Encrypt a session init message.
    pub fn encrypt_init(&self, dest: &PublicKey, init: &SessionInit) -> Result<Vec<u8>, WireError> {
        init.encrypt(&self.secret_ed, dest, &self.group_auth)
    }

    /// Encrypt a session ack message.
    pub fn encrypt_ack(
        &self,
        dest: &PublicKey,
        ack: &crate::SessionAck,
    ) -> Result<Vec<u8>, WireError> {
        ack.encrypt(&self.secret_ed, dest, &self.group_auth)
    }

    /// Release pending messages after a full timeout without writes.
    /// Leaves active sessions, including their replay protection, intact.
    pub fn cleanup_pending(&self) {
        self.peers.write().retain(|_, state| {
            !matches!(state, PeerSession::Pending(pending) if pending.last_write.elapsed() > SESSION_TIMEOUT)
        });
    }

    /// Clean up expired sessions and buffers. Explicit cleanup measures
    /// pending age from creation of the Init, including across retries.
    pub fn cleanup(&self) {
        self.peers.write().retain(|_, state| {
            !matches!(state, PeerSession::Pending(pending) if pending.buffer.is_expired(SESSION_TIMEOUT))
        });
        for (key, session) in self.active_sessions() {
            let info = session.read();
            if info.last_activity.elapsed() >= SESSION_TIMEOUT {
                let mut peers = self.peers.write();
                if peers.get(&key).is_some_and(|peer| peer.holds(&session)) {
                    peers.remove(&key);
                }
            }
        }
    }
}

/// Result of handling incoming session data.
pub enum HandleResult {
    /// Data was ignored (e.g., dummy packet).
    Ignored,
    /// Error processing data.
    Error,
    /// Received decrypted payload.
    Received { payload: Vec<u8> },
    /// Need to send an init message.
    SendInit { dest: PublicKey, init: SessionInit },
    /// Need to send an ack message.
    SendAck {
        dest: PublicKey,
        ack: crate::SessionAck,
        buffered_data: Option<Vec<u8>>,
    },
    /// Need to send buffered data.
    SendBuffered { dest: PublicKey, data: Vec<u8> },
}

impl std::fmt::Debug for HandleResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ignored => f.write_str("Ignored"),
            Self::Error => f.write_str("Error"),
            Self::Received { payload } => f
                .debug_struct("Received")
                .field("bytes", &payload.len())
                .finish_non_exhaustive(),
            Self::SendInit { dest, .. } => f
                .debug_struct("SendInit")
                .field("dest", dest)
                .finish_non_exhaustive(),
            Self::SendAck {
                dest,
                buffered_data,
                ..
            } => f
                .debug_struct("SendAck")
                .field("dest", dest)
                .field("buffered_bytes", &buffered_data.as_ref().map(Vec::len))
                .finish_non_exhaustive(),
            Self::SendBuffered { dest, data } => f
                .debug_struct("SendBuffered")
                .field("dest", dest)
                .field("bytes", &data.len())
                .finish_non_exhaustive(),
        }
    }
}

/// Result of a write operation.
#[derive(Debug)]
pub enum WriteResult {
    /// Data is ready to send.
    Send { data: Vec<u8> },
    /// Need to send init first, data is buffered.
    NeedInit { dest: PublicKey, init: SessionInit },
}
