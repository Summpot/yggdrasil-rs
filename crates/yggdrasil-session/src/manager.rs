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
        mut update: impl FnMut(&mut SessionInfo, Option<SessionBuffer>) -> HandleResult,
    ) -> HandleResult {
        // Zero cannot advance any unsigned sequence. Reject before taking a
        // pending message or installing a session with a wrapped predecessor.
        if init.seq == 0 {
            return HandleResult::Ignored;
        }
        loop {
            if let Some(result) = self.with_active(key, |info| update(info, None)) {
                return result;
            }
            let mut peers = self.peers.write();
            if matches!(peers.get(key), Some(PeerSession::Active(_))) {
                continue;
            }
            // Finish the first update under the map lock. No one can hold
            // this new session yet, and a competing Ack cannot steal its data.
            let (session, buffer) = Self::promote(&mut peers, key, init);
            return update(&mut session.write(), buffer);
        }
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
        self.with_session_for_init(pub_key, init, |info, buf| {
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
        self.with_session_for_init(pub_key, &ack.inner, |info, buffer| {
            if !info.handle_ack(ack) {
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
        self.with_active(pub_key, |info| {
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
        })
        .unwrap_or_else(|| {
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
        })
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, time::Duration};

    // Public callers can keep a guard on an established session. No other
    // peer should be locked out of the manager while we wait for that guard.
    #[test]
    fn a_busy_session_does_not_block_other_peers() {
        let sessions = SessionManager::new(SecretKey::generate());
        let busy = SecretKey::generate().public_key();
        let other = SecretKey::generate().public_key();
        let init = SessionInit::new(&Default::default(), &Default::default(), 0);
        let (session, _) = sessions.session_for_init(&busy, &init);
        for operation in ["write", "receive", "init", "list", "cleanup"] {
            std::thread::scope(|scope| {
                let guard = session.write();
                let worker = scope.spawn(|| match operation {
                    "write" => {
                        sessions.write_to(busy, vec![1]);
                    }
                    "receive" => {
                        sessions.handle_data(&busy, &[SessionType::Traffic as u8]);
                    }
                    "init" => {
                        sessions.handle_init(&busy, &init);
                    }
                    "list" => {
                        sessions.list_sessions();
                    }
                    _ => sessions.cleanup(),
                });
                let deadline = Instant::now() + Duration::from_secs(2);
                // Ensure the worker has reached this session before
                // running a second request. Avoid timing assumptions.
                while !worker.is_finished() && Arc::strong_count(&session) == 2 {
                    assert!(Instant::now() < deadline);
                    std::thread::yield_now();
                }
                let mgr = &sessions;
                let (done, check) = mpsc::channel();
                scope.spawn(move || {
                    let result = mgr.write_to(other, vec![2]);
                    let _ = done.send(matches!(result, WriteResult::NeedInit { .. }));
                });
                let result = check.recv_timeout(Duration::from_secs(2));
                drop(guard);
                assert_eq!(result, Ok(true), "waiting for {operation}");
            });
        }
    }

    #[test]
    fn a_blocked_writer_rechecks_the_session_after_retirement() {
        let sessions = SessionManager::new(SecretKey::generate());
        let key = SecretKey::generate().public_key();
        let init = SessionInit::new(&Default::default(), &Default::default(), 0);
        let (old, _) = sessions.session_for_init(&key, &init);
        std::thread::scope(|scope| {
            let guard = old.write();
            let writer = scope.spawn(|| sessions.write_to(key, vec![42]));
            let deadline = Instant::now() + Duration::from_secs(2);
            while Arc::strong_count(&old) == 2 {
                assert!(Instant::now() < deadline);
                std::thread::yield_now();
            }
            sessions
                .peers
                .try_write_for(Duration::from_secs(2))
                .unwrap()
                .remove(&key);
            let (new, _) = sessions.session_for_init(&key, &init);
            drop(guard);
            assert!(matches!(writer.join().unwrap(), WriteResult::Send { .. }));
            assert_eq!(old.read().tx, 0);
            assert_eq!(new.read().tx, 1);
        });
    }

    fn age_pending(manager: &SessionManager, key: &PublicKey, idle: bool) {
        let mut peers = manager.peers.write();
        let Some(PeerSession::Pending(pending)) = peers.get_mut(key) else {
            panic!("missing pending handshake")
        };
        let elapsed = SESSION_TIMEOUT + Duration::from_secs(1);
        pending.buffer.created_at -= elapsed;
        if idle {
            pending.last_write -= elapsed;
        }
    }

    #[test]
    fn pending_maintenance_releases_idle_data_but_keeps_new_writes_and_replay_state() {
        let manager = SessionManager::new(SecretKey::generate());
        let idle = SecretKey::generate().public_key();
        let fresh = SecretKey::generate().public_key();
        let peer = SecretKey::generate().public_key();
        for key in [idle, fresh] {
            manager.write_to(key, vec![42]);
        }
        age_pending(&manager, &idle, true);
        age_pending(&manager, &fresh, false);
        let init = SessionInit::new(&Default::default(), &Default::default(), 0);
        assert!(matches!(
            manager.handle_init(&peer, &init),
            HandleResult::SendAck { .. }
        ));
        let active = manager.get_session(&peer).unwrap();
        active.write().last_activity -= SESSION_TIMEOUT + Duration::from_secs(1);

        manager.cleanup_pending();
        assert!(!manager.peers.read().contains_key(&idle));
        assert!(manager.peers.read().contains_key(&fresh));
        assert!(matches!(
            manager.handle_init(&peer, &init),
            HandleResult::Ignored
        ));
        // Explicit library cleanup still expires buffers by creation time.
        manager.cleanup();
        assert!(manager.peers.read().is_empty());
    }

    #[test]
    fn a_late_ack_does_not_release_an_abandoned_message() {
        let a = SecretKey::generate();
        let b = SecretKey::generate();
        let (alice, bob) = (a.public_key(), b.public_key());
        let sender = SessionManager::new(a);
        let receiver = SessionManager::new(b);
        let WriteResult::NeedInit { init, .. } = sender.write_to(bob, vec![9]) else {
            panic!()
        };
        let frame = sender.encrypt_init(&bob, &init).unwrap();
        let HandleResult::SendAck { ack, .. } = receiver.handle_data(&alice, &frame) else {
            panic!()
        };
        age_pending(&sender, &bob, true);
        sender.cleanup_pending();
        let frame = receiver.encrypt_ack(&alice, &ack).unwrap();
        assert!(matches!(
            sender.handle_data(&bob, &frame),
            HandleResult::Ignored
        ));
    }

    #[test]
    fn continuous_writes_can_recover_after_the_first_ack_is_lost() {
        let a = SecretKey::generate();
        let b = SecretKey::generate();
        let (alice, bob) = (a.public_key(), b.public_key());
        let sender = SessionManager::new(a);
        let receiver = SessionManager::new(b);
        let send = |byte| {
            let WriteResult::NeedInit { init, .. } = sender.write_to(bob, vec![byte]) else {
                panic!()
            };
            let frame = sender.encrypt_init(&bob, &init).unwrap();
            (init, receiver.handle_data(&alice, &frame))
        };
        let (first, ack) = send(1);
        assert!(matches!(ack, HandleResult::SendAck { .. })); // dropped
        assert!(matches!(send(2).1, HandleResult::Ignored));
        age_pending(&sender, &bob, false);
        let (next, reply) = send(3);
        assert!(next.seq > first.seq);
        assert_ne!(next.current, first.current);
        assert_ne!(next.next, first.next);
        let HandleResult::SendAck { ack, .. } = reply else {
            panic!()
        };
        let frame = receiver.encrypt_ack(&alice, &ack).unwrap();
        let HandleResult::SendBuffered { data, .. } = sender.handle_data(&bob, &frame) else {
            panic!()
        };
        assert_eq!(data, [3]);
        let WriteResult::Send { data } = sender.write_to(bob, data) else {
            panic!()
        };
        assert!(
            matches!(receiver.handle_data(&alice, &data), HandleResult::Received { payload } if payload == [3])
        );
    }
}
