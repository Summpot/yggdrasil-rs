//! Session-proto nodeinfo request/response, matching yggdrasil-go.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::{Mutex, RwLock};
use tokio::sync::oneshot;
use yggdrasil_types::PublicKey;

use crate::proto::{
    DEBUG_GET_PEERS_REQUEST, DEBUG_GET_PEERS_RESPONSE, DEBUG_GET_SELF_REQUEST,
    DEBUG_GET_SELF_RESPONSE, DEBUG_GET_TREE_REQUEST, DEBUG_GET_TREE_RESPONSE, PROTO_DEBUG,
    PROTO_NODEINFO_REQUEST, PROTO_NODEINFO_RESPONSE, SESSION_PROTO,
};

/// How long admin `getNodeInfo` waits for a remote reply.
pub const NODEINFO_TIMEOUT: Duration = Duration::from_secs(6);

/// Callback used to send a session payload toward a public key.
pub type SessionSendFn = Arc<dyn Fn(PublicKey, Vec<u8>) + Send + Sync>;

/// Builds the JSON body for a debug getSelf reply.
pub type DebugSelfFn = Arc<dyn Fn() -> serde_json::Value + Send + Sync>;
/// Lists peer or tree public keys for debug replies.
pub type DebugKeysFn = Arc<dyn Fn() -> Vec<PublicKey> + Send + Sync>;

/// A remote request type shared by the session protocol and admin handlers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Query {
    NodeInfo,
    DebugSelf,
    DebugPeers,
    DebugTree,
}

impl Query {
    fn packet(self) -> Vec<u8> {
        match self {
            Self::NodeInfo => vec![SESSION_PROTO, PROTO_NODEINFO_REQUEST],
            Self::DebugSelf => debug_payload(DEBUG_GET_SELF_REQUEST),
            Self::DebugPeers => debug_payload(DEBUG_GET_PEERS_REQUEST),
            Self::DebugTree => debug_payload(DEBUG_GET_TREE_REQUEST),
        }
    }
}

// There is no request ID on the wire. Only the newest waiter for a given
// peer and reply type can receive a response.
type ReplyKey = (PublicKey, Query);
type Pending = Mutex<HashMap<ReplyKey, oneshot::Sender<Vec<u8>>>>;

struct Waiter<'a> {
    pending: &'a Pending,
    key: ReplyKey,
    rx: oneshot::Receiver<Vec<u8>>,
}

impl Drop for Waiter<'_> {
    fn drop(&mut self) {
        // Also run when the caller cancels. Never evict a live replacement.
        self.rx.close();
        let mut pending = self.pending.lock();
        if pending
            .get(&self.key)
            .is_some_and(oneshot::Sender::is_closed)
        {
            pending.remove(&self.key);
        }
    }
}

/// Local nodeinfo plus pending remote callbacks (nodeinfo and debug proto).
pub struct NodeInfoHub {
    local: RwLock<serde_json::Value>,
    pending: Pending,
    send: RwLock<Option<SessionSendFn>>,
    debug_self: RwLock<Option<DebugSelfFn>>,
    debug_peers: RwLock<Option<DebugKeysFn>>,
    debug_tree: RwLock<Option<DebugKeysFn>>,
}

impl NodeInfoHub {
    pub fn new(local: serde_json::Value) -> Self {
        Self {
            local: RwLock::new(local),
            pending: Mutex::new(HashMap::new()),
            send: RwLock::new(None),
            debug_self: RwLock::new(None),
            debug_peers: RwLock::new(None),
            debug_tree: RwLock::new(None),
        }
    }

    pub fn set_debug_self(&self, f: DebugSelfFn) {
        *self.debug_self.write() = Some(f);
    }

    pub fn set_debug_peers(&self, f: DebugKeysFn) {
        *self.debug_peers.write() = Some(f);
    }

    pub fn set_debug_tree(&self, f: DebugKeysFn) {
        *self.debug_tree.write() = Some(f);
    }

    pub fn snapshot(&self) -> serde_json::Value {
        self.local.read().clone()
    }

    pub fn set_local(&self, value: serde_json::Value) {
        *self.local.write() = value;
    }

    pub fn set_send(&self, send: SessionSendFn) {
        *self.send.write() = Some(send);
    }

    /// Handle an inbound proto payload (bytes after `SESSION_PROTO`).
    ///
    /// A nodeinfo request returns the response session payload to send back.
    pub fn handle_incoming(&self, from: &PublicKey, proto: &[u8]) -> Option<Vec<u8>> {
        let (query, data) = match proto {
            [PROTO_NODEINFO_REQUEST, ..] => {
                let mut out = vec![SESSION_PROTO, PROTO_NODEINFO_RESPONSE];
                serde_json::to_writer(&mut out, &*self.local.read()).ok()?;
                return Some(out);
            }
            [PROTO_DEBUG, DEBUG_GET_SELF_REQUEST, ..] => {
                let callback = self.debug_self.read().clone();
                let json = callback
                    .map(|f| f())
                    .unwrap_or_else(|| serde_json::json!({}));
                let mut out = debug_payload(DEBUG_GET_SELF_RESPONSE);
                serde_json::to_writer(&mut out, &json).ok()?;
                return Some(out);
            }
            [PROTO_DEBUG, DEBUG_GET_PEERS_REQUEST, ..] => {
                return Some(debug_keys(DEBUG_GET_PEERS_RESPONSE, &self.debug_peers));
            }
            [PROTO_DEBUG, DEBUG_GET_TREE_REQUEST, ..] => {
                return Some(debug_keys(DEBUG_GET_TREE_RESPONSE, &self.debug_tree));
            }
            [PROTO_NODEINFO_RESPONSE, data @ ..] => (Query::NodeInfo, data),
            [PROTO_DEBUG, DEBUG_GET_SELF_RESPONSE, data @ ..] => (Query::DebugSelf, data),
            [PROTO_DEBUG, DEBUG_GET_PEERS_RESPONSE, data @ ..] => (Query::DebugPeers, data),
            [PROTO_DEBUG, DEBUG_GET_TREE_RESPONSE, data @ ..] => (Query::DebugTree, data),
            _ => return None,
        };
        let tx = self.pending.lock().remove(&(*from, query));
        if let Some(tx) = tx {
            let _ = tx.send(data.to_vec());
        }
        None
    }

    /// Send a nodeinfo request and wait for the JSON document.
    pub async fn request(&self, key: PublicKey) -> Result<serde_json::Value, String> {
        let bytes = self.query(key, Query::NodeInfo).await?;
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid nodeinfo JSON: {e}"))
    }

    /// Send a debug getSelf request and wait for the JSON document.
    pub async fn request_debug_self(&self, key: PublicKey) -> Result<serde_json::Value, String> {
        let bytes = self.query(key, Query::DebugSelf).await?;
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid debug JSON: {e}"))
    }

    /// Send a debug getPeers request and wait for concatenated keys.
    pub async fn request_debug_peers(&self, key: PublicKey) -> Result<Vec<u8>, String> {
        self.query(key, Query::DebugPeers).await
    }

    /// Send a debug getTree request and wait for concatenated keys.
    pub async fn request_debug_tree(&self, key: PublicKey) -> Result<Vec<u8>, String> {
        self.query(key, Query::DebugTree).await
    }

    async fn query(&self, key: PublicKey, query: Query) -> Result<Vec<u8>, String> {
        let (tx, rx) = oneshot::channel();
        let mut waiter = Waiter {
            pending: &self.pending,
            key: (key, query),
            rx,
        };
        self.pending.lock().insert(waiter.key, tx);

        let send = self.send.read().clone();
        if let Some(send) = send {
            send(key, query.packet());
        }
        match tokio::time::timeout(NODEINFO_TIMEOUT, &mut waiter.rx).await {
            Ok(Ok(bytes)) => Ok(bytes),
            Ok(Err(_)) if query == Query::NodeInfo => {
                Err("nodeinfo response channel closed".into())
            }
            Ok(Err(_)) => Err("debug response channel closed".into()),
            Err(_) => Err("timed out waiting for response".into()),
        }
    }
}

fn debug_payload(dtype: u8) -> Vec<u8> {
    vec![SESSION_PROTO, PROTO_DEBUG, dtype]
}

fn debug_keys(dtype: u8, source: &RwLock<Option<DebugKeysFn>>) -> Vec<u8> {
    let callback = source.read().clone();
    let mut out = debug_payload(dtype);
    if let Some(callback) = callback {
        for key in callback() {
            out.extend_from_slice(key.as_bytes());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use yggdrasil_types::PrivateKey;

    #[test]
    fn request_packet_is_answered_with_local_nodeinfo() {
        let hub = NodeInfoHub::new(serde_json::json!({"name": "alpha"}));
        let from = PrivateKey::generate().public_key();
        let reply = hub
            .handle_incoming(&from, &[PROTO_NODEINFO_REQUEST])
            .expect("response");
        assert_eq!(reply[0], SESSION_PROTO);
        assert_eq!(reply[1], PROTO_NODEINFO_RESPONSE);
        let doc: serde_json::Value = serde_json::from_slice(&reply[2..]).unwrap();
        assert_eq!(doc["name"], "alpha");
    }

    #[tokio::test]
    async fn response_is_delivered_to_waiter() {
        let hub = Arc::new(NodeInfoHub::new(serde_json::json!({})));
        let remote = PrivateKey::generate().public_key();
        let hub_wait = Arc::clone(&hub);
        let task = tokio::spawn(async move { hub_wait.request(remote).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        let json = serde_json::to_vec(&serde_json::json!({"buildname": "yggdrasil"})).unwrap();
        let mut proto = vec![PROTO_NODEINFO_RESPONSE];
        proto.extend_from_slice(&json);
        assert!(hub.handle_incoming(&remote, &proto).is_none());
        let got = task.await.unwrap().unwrap();
        assert_eq!(got["buildname"], "yggdrasil");
    }

    #[tokio::test]
    async fn missing_remote_times_out() {
        let hub = NodeInfoHub::new(serde_json::json!({}));
        let remote = PrivateKey::generate().public_key();
        let started = std::time::Instant::now();
        let err = hub.request(remote).await.unwrap_err();
        assert!(err.contains("timed out"), "{err}");
        let elapsed = started.elapsed();
        assert!(hub.pending.lock().is_empty());
        assert!(
            elapsed >= Duration::from_secs(5) && elapsed < Duration::from_secs(8),
            "timeout was {elapsed:?}"
        );
    }

    #[test]
    fn debug_get_self_request_is_answered() {
        let hub = NodeInfoHub::new(serde_json::json!({}));
        hub.set_debug_self(Arc::new(
            || serde_json::json!({"key": "abc", "routing_entries": "1"}),
        ));
        let from = PrivateKey::generate().public_key();
        let reply = hub
            .handle_incoming(&from, &[PROTO_DEBUG, DEBUG_GET_SELF_REQUEST])
            .expect("debug self response");
        assert_eq!(reply[0], SESSION_PROTO);
        assert_eq!(reply[1], PROTO_DEBUG);
        assert_eq!(reply[2], DEBUG_GET_SELF_RESPONSE);
        let doc: serde_json::Value = serde_json::from_slice(&reply[3..]).unwrap();
        assert_eq!(doc["key"], "abc");
    }

    #[test]
    fn debug_get_peers_and_tree_requests_are_answered() {
        let hub = NodeInfoHub::new(serde_json::json!({}));
        let peer_key = PrivateKey::generate().public_key();
        let tree_key = PrivateKey::generate().public_key();
        hub.set_debug_peers(Arc::new(move || vec![peer_key]));
        hub.set_debug_tree(Arc::new(move || vec![tree_key]));
        let from = PrivateKey::generate().public_key();

        let peers = hub
            .handle_incoming(&from, &[PROTO_DEBUG, DEBUG_GET_PEERS_REQUEST])
            .expect("peers");
        assert_eq!(peers[0], SESSION_PROTO);
        assert_eq!(peers[1], PROTO_DEBUG);
        assert_eq!(peers[2], DEBUG_GET_PEERS_RESPONSE);
        assert_eq!(&peers[3..], peer_key.as_bytes());

        let tree = hub
            .handle_incoming(&from, &[PROTO_DEBUG, DEBUG_GET_TREE_REQUEST])
            .expect("tree");
        assert_eq!(tree[2], DEBUG_GET_TREE_RESPONSE);
        assert_eq!(&tree[3..], tree_key.as_bytes());
    }

    #[tokio::test]
    async fn debug_response_is_delivered_to_waiter() {
        let hub = Arc::new(NodeInfoHub::new(serde_json::json!({})));
        let remote = PrivateKey::generate().public_key();
        let hub_wait = Arc::clone(&hub);
        let task = tokio::spawn(async move { hub_wait.request_debug_self(remote).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        let json = serde_json::to_vec(&serde_json::json!({"key": "remote"})).unwrap();
        let mut proto = vec![PROTO_DEBUG, DEBUG_GET_SELF_RESPONSE];
        proto.extend_from_slice(&json);
        assert!(hub.handle_incoming(&remote, &proto).is_none());
        let got = task.await.unwrap().unwrap();
        assert_eq!(got["key"], "remote");
    }

    #[tokio::test]
    async fn debug_missing_remote_times_out() {
        let hub = NodeInfoHub::new(serde_json::json!({}));
        let remote = PrivateKey::generate().public_key();
        let started = std::time::Instant::now();
        let err = hub.request_debug_self(remote).await.unwrap_err();
        assert!(err.contains("timed out"), "{err}");
        let elapsed = started.elapsed();
        assert!(hub.pending.lock().is_empty());
        assert!(
            elapsed >= Duration::from_secs(5) && elapsed < Duration::from_secs(8),
            "timeout was {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn requests_are_isolated_by_remote_and_reply_type() {
        let hub = NodeInfoHub::new(serde_json::json!({}));
        let first = PrivateKey::generate().public_key();
        let second = PrivateKey::generate().public_key();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        hub.set_send(Arc::new(move |key, payload| {
            tx.send((key, payload)).unwrap()
        }));

        let replies = async {
            let mut sent = Vec::new();
            for _ in 0..5 {
                sent.push(
                    tokio::time::timeout(Duration::from_secs(1), rx.recv())
                        .await
                        .unwrap()
                        .unwrap(),
                );
            }
            assert!(sent.contains(&(first, vec![2, 1])));
            assert!(sent.contains(&(first, vec![2, 255, 1])));
            assert!(sent.contains(&(first, vec![2, 255, 3])));
            assert!(sent.contains(&(first, vec![2, 255, 5])));
            assert!(sent.contains(&(second, vec![2, 255, 5])));
            for ignored in [&[][..], &[255], &[255, 77, 9], &[11, 3]] {
                assert_eq!(hub.handle_incoming(&first, ignored), None);
            }
            hub.handle_incoming(&second, &[255, 6, 8]);
            hub.handle_incoming(&first, &[255, 6, 7]);
            hub.handle_incoming(&first, &[255, 4, 6]);
            hub.handle_incoming(&first, &[255, 2, b'5']);
            hub.handle_incoming(&first, &[2, b'4']);
        };

        let (info, debug, peers, tree, other, ()) = tokio::join!(
            hub.request(first),
            hub.request_debug_self(first),
            hub.request_debug_peers(first),
            hub.request_debug_tree(first),
            hub.request_debug_tree(second),
            replies,
        );
        assert_eq!(info.unwrap(), 4);
        assert_eq!(debug.unwrap(), 5);
        assert_eq!(peers.unwrap(), vec![6]);
        assert_eq!(tree.unwrap(), vec![7]);
        assert_eq!(other.unwrap(), vec![8]);
    }

    #[tokio::test]
    async fn only_latest_waiter_for_the_same_reply_wins() {
        let hub = NodeInfoHub::new(serde_json::json!({}));
        let key = PrivateKey::generate().public_key();
        let mut old = std::pin::pin!(hub.request(key));
        let mut current = std::pin::pin!(hub.request(key));
        for task in [&mut old, &mut current] {
            tokio::select! {
                biased;
                _ = task => panic!("waiting for nodeinfo"),
                _ = std::future::ready(()) => {}
            }
        }
        assert_eq!(old.await.unwrap_err(), "nodeinfo response channel closed");
        hub.handle_incoming(&key, &[PROTO_NODEINFO_RESPONSE, b'1']);
        assert_eq!(current.await.unwrap(), 1);
    }

    #[tokio::test]
    async fn cancelling_a_query_cleans_up_without_unsubscribing_a_replacement() {
        let hub = NodeInfoHub::new(serde_json::json!({}));
        let key = PrivateKey::generate().public_key();
        let mut old = Box::pin(hub.request_debug_tree(key));
        let mut replacement = Box::pin(hub.request_debug_tree(key));
        for task in [&mut old, &mut replacement] {
            tokio::select! {
                biased;
                _ = task => panic!("waiting for debug tree"),
                _ = std::future::ready(()) => {}
            }
        }
        drop(old);
        assert_eq!(hub.pending.lock().len(), 1);
        drop(replacement);
        assert!(hub.pending.lock().is_empty());
    }
}
