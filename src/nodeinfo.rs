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

/// Local nodeinfo plus pending remote callbacks (nodeinfo and debug proto).
pub struct NodeInfoHub {
    local: RwLock<serde_json::Value>,
    pending: Mutex<HashMap<[u8; 32], oneshot::Sender<Vec<u8>>>>,
    pending_self: Mutex<HashMap<[u8; 32], oneshot::Sender<Vec<u8>>>>,
    pending_peers: Mutex<HashMap<[u8; 32], oneshot::Sender<Vec<u8>>>>,
    pending_tree: Mutex<HashMap<[u8; 32], oneshot::Sender<Vec<u8>>>>,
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
            pending_self: Mutex::new(HashMap::new()),
            pending_peers: Mutex::new(HashMap::new()),
            pending_tree: Mutex::new(HashMap::new()),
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
        if proto.is_empty() {
            return None;
        }
        match proto[0] {
            PROTO_NODEINFO_REQUEST => {
                let json = serde_json::to_vec(&*self.local.read()).ok()?;
                let mut out = Vec::with_capacity(2 + json.len());
                out.push(SESSION_PROTO);
                out.push(PROTO_NODEINFO_RESPONSE);
                out.extend_from_slice(&json);
                Some(out)
            }
            PROTO_NODEINFO_RESPONSE => {
                if let Some(tx) = self.pending.lock().remove(from.as_bytes()) {
                    let _ = tx.send(proto[1..].to_vec());
                }
                None
            }
            PROTO_DEBUG => self.handle_debug(from, &proto[1..]),
            _ => None,
        }
    }

    fn handle_debug(&self, from: &PublicKey, body: &[u8]) -> Option<Vec<u8>> {
        if body.is_empty() {
            return None;
        }
        match body[0] {
            DEBUG_GET_SELF_REQUEST => {
                let json = self
                    .debug_self
                    .read()
                    .as_ref()
                    .map(|f| f())
                    .unwrap_or_else(|| serde_json::json!({}));
                let bytes = serde_json::to_vec(&json).ok()?;
                Some(debug_payload(DEBUG_GET_SELF_RESPONSE, &bytes))
            }
            DEBUG_GET_SELF_RESPONSE => {
                if let Some(tx) = self.pending_self.lock().remove(from.as_bytes()) {
                    let _ = tx.send(body[1..].to_vec());
                }
                None
            }
            DEBUG_GET_PEERS_REQUEST => {
                let keys = self
                    .debug_peers
                    .read()
                    .as_ref()
                    .map(|f| f())
                    .unwrap_or_default();
                Some(debug_payload(
                    DEBUG_GET_PEERS_RESPONSE,
                    &concat_keys(&keys),
                ))
            }
            DEBUG_GET_PEERS_RESPONSE => {
                if let Some(tx) = self.pending_peers.lock().remove(from.as_bytes()) {
                    let _ = tx.send(body[1..].to_vec());
                }
                None
            }
            DEBUG_GET_TREE_REQUEST => {
                let keys = self
                    .debug_tree
                    .read()
                    .as_ref()
                    .map(|f| f())
                    .unwrap_or_default();
                Some(debug_payload(DEBUG_GET_TREE_RESPONSE, &concat_keys(&keys)))
            }
            DEBUG_GET_TREE_RESPONSE => {
                if let Some(tx) = self.pending_tree.lock().remove(from.as_bytes()) {
                    let _ = tx.send(body[1..].to_vec());
                }
                None
            }
            _ => None,
        }
    }

    /// Send a nodeinfo request and wait for the JSON document.
    pub async fn request(&self, key: PublicKey) -> Result<serde_json::Value, String> {
        let (tx, rx) = oneshot::channel();
        self.pending.lock().insert(*key.as_bytes(), tx);
        if let Some(send) = self.send.read().clone() {
            send(key, vec![SESSION_PROTO, PROTO_NODEINFO_REQUEST]);
        }
        match tokio::time::timeout(NODEINFO_TIMEOUT, rx).await {
            Ok(Ok(bytes)) => serde_json::from_slice(&bytes)
                .map_err(|e| format!("invalid nodeinfo JSON: {e}")),
            Ok(Err(_)) => Err("nodeinfo response channel closed".to_string()),
            Err(_) => {
                self.pending.lock().remove(key.as_bytes());
                Err("timed out waiting for response".to_string())
            }
        }
    }

    /// Send a debug getSelf request and wait for the JSON document.
    pub async fn request_debug_self(&self, key: PublicKey) -> Result<serde_json::Value, String> {
        let bytes = self
            .request_debug(&self.pending_self, key, DEBUG_GET_SELF_REQUEST)
            .await?;
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid debug JSON: {e}"))
    }

    /// Send a debug getPeers request and wait for concatenated keys.
    pub async fn request_debug_peers(&self, key: PublicKey) -> Result<Vec<u8>, String> {
        self.request_debug(&self.pending_peers, key, DEBUG_GET_PEERS_REQUEST)
            .await
    }

    /// Send a debug getTree request and wait for concatenated keys.
    pub async fn request_debug_tree(&self, key: PublicKey) -> Result<Vec<u8>, String> {
        self.request_debug(&self.pending_tree, key, DEBUG_GET_TREE_REQUEST)
            .await
    }

    async fn request_debug(
        &self,
        pending: &Mutex<HashMap<[u8; 32], oneshot::Sender<Vec<u8>>>>,
        key: PublicKey,
        dtype: u8,
    ) -> Result<Vec<u8>, String> {
        let (tx, rx) = oneshot::channel();
        pending.lock().insert(*key.as_bytes(), tx);
        if let Some(send) = self.send.read().clone() {
            send(key, vec![SESSION_PROTO, PROTO_DEBUG, dtype]);
        }
        match tokio::time::timeout(NODEINFO_TIMEOUT, rx).await {
            Ok(Ok(bytes)) => Ok(bytes),
            Ok(Err(_)) => Err("debug response channel closed".to_string()),
            Err(_) => {
                pending.lock().remove(key.as_bytes());
                Err("timed out waiting for response".to_string())
            }
        }
    }
}

fn debug_payload(dtype: u8, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + data.len());
    out.push(SESSION_PROTO);
    out.push(PROTO_DEBUG);
    out.push(dtype);
    out.extend_from_slice(data);
    out
}

fn concat_keys(keys: &[PublicKey]) -> Vec<u8> {
    let mut out = Vec::with_capacity(keys.len() * 32);
    for k in keys {
        out.extend_from_slice(k.as_bytes());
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
        assert!(
            elapsed >= Duration::from_secs(5) && elapsed < Duration::from_secs(8),
            "timeout was {elapsed:?}"
        );
    }

    #[test]
    fn debug_get_self_request_is_answered() {
        let hub = NodeInfoHub::new(serde_json::json!({}));
        hub.set_debug_self(Arc::new(|| serde_json::json!({"key": "abc", "routing_entries": "1"})));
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
        assert!(
            elapsed >= Duration::from_secs(5) && elapsed < Duration::from_secs(8),
            "timeout was {elapsed:?}"
        );
    }
}
