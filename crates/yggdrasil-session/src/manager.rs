//! Session manager for handling multiple sessions.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use parking_lot::RwLock;
use yggdrasil_crypto::box_crypto::{self, BoxPriv};
use yggdrasil_types::{PublicKey, SecretKey, WireError};

use crate::{GroupAuth, SESSION_TIMEOUT, SessionBuffer, SessionInfo, SessionInit, SessionType};

/// Snapshot of an active session for introspection.
#[derive(Debug, Clone)]
pub struct SessionStats {
    pub peer: PublicKey,
    pub since: Instant,
    pub last_activity: Instant,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

// A peer has either a single replaceable message or an active session.
// The map lock protects promotion. Established peers have independent locks.
enum PeerSession {
    Pending(Box<SessionBuffer>),
    Active(Arc<RwLock<SessionInfo>>),
}

impl PeerSession {
    fn pending() -> Self {
        let (current_pub, current_priv) = box_crypto::generate_keypair();
        let (next_pub, next_priv) = box_crypto::generate_keypair();
        Self::Pending(Box::new(SessionBuffer::new(
            current_pub,
            current_priv,
            next_pub,
            next_priv,
        )))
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

    /// Get or create a session from an init message.
    pub fn session_for_init(
        &self,
        pub_key: &PublicKey,
        init: &SessionInit,
    ) -> (Arc<RwLock<SessionInfo>>, Option<SessionBuffer>) {
        self.with_session_for_init(pub_key, init, |session, buffer| (session, buffer))
    }

    // Complete the first update before publishing a new session. Otherwise a
    // duplicate Ack can win the sequence check without receiving the buffer.
    fn with_session_for_init<T>(
        &self,
        pub_key: &PublicKey,
        init: &SessionInit,
        update: impl FnOnce(Arc<RwLock<SessionInfo>>, Option<SessionBuffer>) -> T,
    ) -> T {
        let mut peers = self.peers.write();
        if let Some(PeerSession::Active(session)) = peers.get(pub_key) {
            let session = Arc::clone(session);
            drop(peers);
            return update(session, None);
        }

        let mut info = SessionInfo::new(*pub_key, init.current, init.next, init.seq);
        let buffer = match peers.remove(pub_key) {
            Some(PeerSession::Pending(buf)) => {
                info.send_pub = buf.init.current;
                info.send_priv = buf.current_priv.clone();
                info.next_pub = buf.init.next;
                info.next_priv = buf.next_priv.clone();
                info.fix_shared(0, 0);
                Some(*buf)
            }
            _ => None,
        };
        let session = Arc::new(RwLock::new(info));
        let result = update(Arc::clone(&session), buffer);
        peers.insert(*pub_key, PeerSession::Active(session));
        result
    }

    /// Handle incoming session data.
    pub fn handle_data(&self, from: &PublicKey, data: &[u8]) -> HandleResult {
        if data.is_empty() {
            return HandleResult::Ignored;
        }

        let packet_type = SessionType::from_byte(data[0]);
        tracing::debug!(
            from = %hex::encode(&from.as_bytes()[..8]),
            packet_type = data[0],
            data_len = data.len(),
            packet_name = match packet_type {
                Some(SessionType::Dummy) => "Dummy",
                Some(SessionType::Init) => "Init",
                Some(SessionType::Ack) => "Ack",
                Some(SessionType::Traffic) => "Traffic",
                None => "Unknown",
            },
            "Session: Received packet"
        );

        match packet_type {
            None | Some(SessionType::Dummy) => HandleResult::Ignored,
            Some(SessionType::Init) => {
                if let Some(init) =
                    SessionInit::decrypt(&self.secret_box, from, data, &self.group_auth)
                {
                    tracing::debug!(
                        from = %hex::encode(&from.as_bytes()[..8]),
                        "Session: Init decrypted successfully"
                    );
                    self.handle_init(from, &init)
                } else {
                    tracing::warn!(
                        from = %hex::encode(&from.as_bytes()[..8]),
                        "Session: Failed to decrypt Init packet"
                    );
                    HandleResult::Error
                }
            }
            Some(SessionType::Ack) => {
                if let Some(ack) =
                    crate::SessionAck::decrypt(&self.secret_box, from, data, &self.group_auth)
                {
                    tracing::debug!(
                        from = %hex::encode(&from.as_bytes()[..8]),
                        "Session: Ack decrypted successfully"
                    );
                    self.handle_ack(from, &ack)
                } else {
                    tracing::warn!(
                        from = %hex::encode(&from.as_bytes()[..8]),
                        "Session: Failed to decrypt Ack packet"
                    );
                    HandleResult::Error
                }
            }
            Some(SessionType::Traffic) => self.handle_traffic(from, data),
        }
    }

    fn handle_init(&self, pub_key: &PublicKey, init: &SessionInit) -> HandleResult {
        tracing::debug!(
            from = %hex::encode(&pub_key.as_bytes()[..8]),
            seq = init.seq,
            key_seq = init.key_seq,
            "Session: Processing Init message"
        );
        self.with_session_for_init(pub_key, init, |session, buf| {
            let mut info = session.write();
            if !info.handle_init(init) {
                return HandleResult::Ignored;
            }
            let ack = info.create_ack();
            HandleResult::SendAck {
                dest: *pub_key,
                ack,
                buffered_data: buf.and_then(|b| b.data),
            }
        })
    }

    fn handle_ack(&self, pub_key: &PublicKey, ack: &crate::SessionAck) -> HandleResult {
        self.with_session_for_init(pub_key, &ack.inner, |session, buffer| {
            if !session.write().handle_ack(ack) {
                return HandleResult::Ignored;
            }

            match buffer.and_then(|buf| buf.data) {
                Some(data) => HandleResult::SendBuffered {
                    dest: *pub_key,
                    data,
                },
                None => HandleResult::Ignored,
            }
        })
    }

    fn handle_traffic(&self, pub_key: &PublicKey, msg: &[u8]) -> HandleResult {
        if let Some(PeerSession::Active(session)) = self.peers.read().get(pub_key) {
            let mut info = session.write();
            tracing::debug!(
                from = %hex::encode(&pub_key.as_bytes()[..8]),
                recv_nonce = info.recv_nonce,
                next_recv_nonce = info.next_recv_nonce,
                msg_len = msg.len(),
                "Session: Found existing session, attempting to decrypt traffic"
            );
            match info.decrypt_traffic(msg) {
                Ok(payload) => {
                    tracing::debug!(
                        from = %hex::encode(&pub_key.as_bytes()[..8]),
                        payload_len = payload.len(),
                        "Session: Traffic decrypted successfully"
                    );
                    HandleResult::Received { payload }
                }
                Err(crate::info::DecryptError::KeyMismatch) => {
                    tracing::warn!(
                        from = %hex::encode(&pub_key.as_bytes()[..8]),
                        "Session: Key mismatch, sending Init to resync"
                    );
                    // Send init to resync
                    let init = info.create_init();
                    HandleResult::SendInit {
                        dest: *pub_key,
                        init,
                    }
                }
                Err(e) => {
                    tracing::error!(
                        from = %hex::encode(&pub_key.as_bytes()[..8]),
                        error = ?e,
                        "Session: Failed to decrypt traffic"
                    );
                    HandleResult::Error
                }
            }
        } else {
            tracing::warn!(
                from = %hex::encode(&pub_key.as_bytes()[..8]),
                "Session: No session found for traffic, sending ephemeral Init"
            );
            // No session - send ephemeral init
            let (current_pub, _) = box_crypto::generate_keypair();
            let (next_pub, _) = box_crypto::generate_keypair();
            let init = SessionInit::new(&current_pub, &next_pub, 0);
            HandleResult::SendInit {
                dest: *pub_key,
                init,
            }
        }
    }

    /// Encrypt and send data to a peer.
    pub fn write_to(&self, to_key: PublicKey, msg: Vec<u8>) -> WriteResult {
        if let Some(PeerSession::Active(session)) = self.peers.read().get(&to_key) {
            return Self::encrypt_traffic(to_key, session, &msg);
        }

        // A concurrent handshake may have completed while acquiring the write lock.
        let mut peers = self.peers.write();
        match peers.entry(to_key).or_insert_with(PeerSession::pending) {
            PeerSession::Active(session) => {
                let session = Arc::clone(session);
                drop(peers);
                Self::encrypt_traffic(to_key, &session, &msg)
            }
            PeerSession::Pending(buf) => {
                tracing::debug!(
                    dest = %hex::encode(&to_key.as_bytes()[..8]),
                    msg_len = msg.len(),
                    "Session: No session exists, buffering and sending Init"
                );
                buf.data = Some(msg);
                WriteResult::NeedInit {
                    dest: to_key,
                    init: buf.init.clone(),
                }
            }
        }
    }

    fn encrypt_traffic(
        to_key: PublicKey,
        session: &RwLock<SessionInfo>,
        msg: &[u8],
    ) -> WriteResult {
        let mut info = session.write();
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

    /// Return a snapshot of all active sessions for observability.
    pub fn list_sessions(&self) -> Vec<SessionStats> {
        self.peers
            .read()
            .iter()
            .filter_map(|(peer, state)| {
                let PeerSession::Active(session) = state else {
                    return None;
                };
                let info = session.read();
                Some(SessionStats {
                    peer: *peer,
                    since: info.since,
                    last_activity: info.last_activity,
                    rx_bytes: info.rx,
                    tx_bytes: info.tx,
                })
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

    /// Clean up expired sessions and buffers.
    pub fn cleanup(&self) {
        self.peers.write().retain(|_, state| match state {
            PeerSession::Pending(buf) => !buf.is_expired(SESSION_TIMEOUT),
            PeerSession::Active(session) => {
                session.read().last_activity.elapsed() < SESSION_TIMEOUT
            }
        });
    }
}

/// Result of handling incoming session data.
#[derive(Debug)]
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

/// Result of a write operation.
#[derive(Debug)]
pub enum WriteResult {
    /// Data is ready to send.
    Send { data: Vec<u8> },
    /// Need to send init first, data is buffered.
    NeedInit { dest: PublicKey, init: SessionInit },
}
