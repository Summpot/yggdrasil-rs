//! Core Yggdrasil node implementation.

use std::sync::Arc;

use parking_lot::RwLock;
use thiserror::Error;
use yggdrasil_address::{Address, Subnet};
use yggdrasil_config::NodeConfig;
use yggdrasil_session::SessionManager;
use yggdrasil_types::{PrivateKey, PublicKey};

use crate::nodeinfo::{NodeInfoHub, SessionSendFn};
use crate::VERSION;

/// Configuration for the Core.
#[derive(Debug, Clone)]
pub struct CoreConfig {
    /// Private key for this node.
    pub private_key: PrivateKey,
}

/// Errors that can occur when starting or running the core.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("network error: {0}")]
    Network(String),
    #[error("already started")]
    AlreadyStarted,
    #[error("not started")]
    NotStarted,
}

/// The core Yggdrasil node.
pub struct Core {
    /// Our private key.
    private_key: PrivateKey,
    /// Our public key.
    public_key: PublicKey,
    /// Our IPv6 address.
    address: Address,
    /// Our subnet.
    subnet: Subnet,
    /// Session manager.
    sessions: Arc<SessionManager>,
    /// Local nodeinfo and remote request callbacks.
    nodeinfo: NodeInfoHub,
    /// Whether the core is running.
    running: RwLock<bool>,
}

impl Core {
    /// Create a new Core from a NodeConfig.
    pub fn new(config: &NodeConfig) -> Result<Self, CoreError> {
        let private_key = config
            .get_private_key()
            .map_err(|e| CoreError::Config(e.to_string()))?;

        let core = Self::with_private_key_and_password(private_key, &config.group_password)?;
        core.nodeinfo.set_local(build_node_info(config));
        Ok(core)
    }

    /// Create a new Core with a specific private key.
    pub fn with_private_key(private_key: PrivateKey) -> Result<Self, CoreError> {
        Self::with_private_key_and_password(private_key, "")
    }

    /// Create a new Core with a group password for session authentication.
    pub fn with_private_key_and_password(
        private_key: PrivateKey,
        group_password: &str,
    ) -> Result<Self, CoreError> {
        let public_key = private_key.public_key();
        if !public_key.is_valid() {
            return Err(CoreError::Config(
                "private key derived an invalid public key".to_string(),
            ));
        }
        let address = yggdrasil_address::addr_for_key(&public_key).ok_or_else(|| {
            CoreError::Config("Failed to derive address from public key".to_string())
        })?;
        let subnet = yggdrasil_address::subnet_for_key(&public_key).ok_or_else(|| {
            CoreError::Config("Failed to derive subnet from public key".to_string())
        })?;

        let sessions = Arc::new(SessionManager::with_group_password(
            private_key.clone(),
            group_password,
        ));

        Ok(Self {
            private_key,
            public_key,
            address,
            subnet,
            sessions,
            nodeinfo: NodeInfoHub::new(serde_json::json!({})),
            running: RwLock::new(false),
        })
    }

    /// Get the node's private key.
    pub fn private_key(&self) -> &PrivateKey {
        &self.private_key
    }

    /// Get the node's public key.
    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// Get the node's IPv6 address.
    pub fn address(&self) -> &Address {
        &self.address
    }

    /// Get the node's subnet.
    pub fn subnet(&self) -> &Subnet {
        &self.subnet
    }

    /// Get the session manager.
    pub fn sessions(&self) -> &Arc<SessionManager> {
        &self.sessions
    }

    /// Local nodeinfo document returned by `getNodeInfo` when no key is given.
    pub fn node_info(&self) -> serde_json::Value {
        self.nodeinfo.snapshot()
    }

    /// Install the callback used to send session-proto payloads.
    pub fn set_session_send(&self, send: SessionSendFn) {
        self.nodeinfo.set_send(send);
    }

    /// Handle an inbound session-proto payload (bytes after `SESSION_PROTO`).
    pub fn handle_session_proto(&self, from: &PublicKey, proto: &[u8]) -> Option<Vec<u8>> {
        self.nodeinfo.handle_incoming(from, proto)
    }

    /// Request nodeinfo from a remote public key and wait up to 6 seconds.
    pub async fn request_remote_nodeinfo(
        &self,
        key: PublicKey,
    ) -> Result<serde_json::Value, String> {
        self.nodeinfo.request(key).await
    }

    /// Install callbacks used to answer inbound debug proto requests.
    pub fn set_debug_sources(
        &self,
        get_self: crate::nodeinfo::DebugSelfFn,
        get_peers: crate::nodeinfo::DebugKeysFn,
        get_tree: crate::nodeinfo::DebugKeysFn,
    ) {
        self.nodeinfo.set_debug_self(get_self);
        self.nodeinfo.set_debug_peers(get_peers);
        self.nodeinfo.set_debug_tree(get_tree);
    }

    /// Debug getSelf from a remote key (6s timeout).
    pub async fn request_debug_self(&self, key: PublicKey) -> Result<serde_json::Value, String> {
        self.nodeinfo.request_debug_self(key).await
    }

    /// Debug getPeers from a remote key (6s timeout).
    pub async fn request_debug_peers(&self, key: PublicKey) -> Result<Vec<u8>, String> {
        self.nodeinfo.request_debug_peers(key).await
    }

    /// Debug getTree from a remote key (6s timeout).
    pub async fn request_debug_tree(&self, key: PublicKey) -> Result<Vec<u8>, String> {
        self.nodeinfo.request_debug_tree(key).await
    }

    /// Start the core.
    pub async fn start(&self) -> Result<(), CoreError> {
        let mut running = self.running.write();
        if *running {
            return Err(CoreError::AlreadyStarted);
        }

        *running = true;

        tracing::info!(
            public_key = %self.public_key,
            address = %self.address,
            subnet = %self.subnet,
            "Yggdrasil node started"
        );

        Ok(())
    }

    /// Stop the core.
    pub async fn stop(&self) -> Result<(), CoreError> {
        let mut running = self.running.write();
        if !*running {
            return Err(CoreError::NotStarted);
        }

        *running = false;

        tracing::info!("Yggdrasil node stopped");

        Ok(())
    }

    /// Check if the core is running.
    pub fn is_running(&self) -> bool {
        *self.running.read()
    }
}

fn build_node_info(config: &NodeConfig) -> serde_json::Value {
    let mut map = match &config.node_info {
        Some(serde_json::Value::Object(m)) => m.clone(),
        Some(other) => {
            let mut m = serde_json::Map::new();
            m.insert("value".to_string(), other.clone());
            m
        }
        None => serde_json::Map::new(),
    };
    if !config.node_info_privacy {
        map.insert(
            "buildname".to_string(),
            serde_json::Value::String("yggdrasil".to_string()),
        );
        map.insert(
            "buildversion".to_string(),
            serde_json::Value::String(VERSION.to_string()),
        );
        map.insert(
            "buildplatform".to_string(),
            serde_json::Value::String(std::env::consts::OS.to_string()),
        );
        map.insert(
            "buildarch".to_string(),
            serde_json::Value::String(std::env::consts::ARCH.to_string()),
        );
    }
    serde_json::Value::Object(map)
}
