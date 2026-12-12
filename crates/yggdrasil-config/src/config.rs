//! Main configuration structure.

use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use yggdrasil_types::{CryptoError, PrivateKey};
use zeroize::Zeroizing;

mod commented;

/// Multicast interface configuration.
#[derive(Clone, Serialize, Deserialize)]
pub struct MulticastInterfaceConfig {
    /// Regular expression to match interface names.
    #[serde(rename = "Regex", default)]
    pub regex: String,
    /// Whether to send multicast beacons.
    #[serde(rename = "Beacon", default)]
    pub beacon: bool,
    /// Whether to listen for multicast beacons.
    #[serde(rename = "Listen", default)]
    pub listen: bool,
    /// Port for multicast (0 = random).
    #[serde(rename = "Port", default, skip_serializing_if = "is_zero")]
    pub port: u16,
    /// Priority for this interface.
    #[serde(rename = "Priority", default, skip_serializing_if = "is_zero_u64")]
    pub priority: u64,
    /// Password for multicast peers.
    #[serde(rename = "Password", default)]
    pub password: String,
}

fn is_zero(v: &u16) -> bool {
    *v == 0
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

impl fmt::Debug for MulticastInterfaceConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MulticastInterfaceConfig")
            .field("regex", &self.regex)
            .field("beacon", &self.beacon)
            .field("listen", &self.listen)
            .field("port", &self.port)
            .field("priority", &self.priority)
            .finish_non_exhaustive()
    }
}

impl Default for MulticastInterfaceConfig {
    fn default() -> Self {
        Self {
            regex: ".*".to_string(),
            beacon: true,
            listen: true,
            port: 0,
            priority: 0,
            password: String::new(),
        }
    }
}

/// Main node configuration.
#[derive(Clone, Serialize, Deserialize)]
pub struct NodeConfig {
    /// Private key in hex format.
    #[serde(
        rename = "PrivateKey",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub private_key: Option<String>,

    /// Path to private key file in PEM format.
    #[serde(
        rename = "PrivateKeyPath",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub private_key_path: Option<PathBuf>,

    /// List of outbound peer connection strings.
    #[serde(rename = "Peers", default)]
    pub peers: Vec<String>,

    /// Peer connections arranged by source interface.
    #[serde(
        rename = "InterfacePeers",
        default,
        skip_serializing_if = "HashMap::is_empty"
    )]
    pub interface_peers: HashMap<String, Vec<String>>,

    /// Listen addresses for incoming connections.
    #[serde(rename = "Listen", default)]
    pub listen: Vec<String>,

    /// Listen address for admin connections.
    #[serde(
        rename = "AdminListen",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub admin_listen: String,

    /// Configuration for multicast interfaces.
    #[serde(rename = "MulticastInterfaces", default)]
    pub multicast_interfaces: Vec<MulticastInterfaceConfig>,

    /// List of allowed peer public keys.
    #[serde(rename = "AllowedPublicKeys", default)]
    pub allowed_public_keys: Vec<String>,

    /// Shared group password for session authentication.
    ///
    /// When set, session traffic can only be exchanged with nodes that
    /// use the same password. Peering and forwarding are unaffected.
    #[serde(
        rename = "GroupPassword",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub group_password: String,

    /// Network interface name for TUN adapter.
    #[serde(rename = "IfName", default)]
    pub if_name: String,

    /// MTU size for TUN interface.
    #[serde(rename = "IfMTU", default)]
    pub if_mtu: u64,

    /// Whether to log lookups.
    #[serde(
        rename = "LogLookups",
        default,
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub log_lookups: bool,

    /// Whether to enable nodeinfo privacy.
    #[serde(rename = "NodeInfoPrivacy", default)]
    pub node_info_privacy: bool,

    /// Optional nodeinfo.
    #[serde(rename = "NodeInfo", default, skip_serializing_if = "Option::is_none")]
    pub node_info: Option<serde_json::Value>,
}

// Credentials can appear inside URI paths, query strings and userinfo.
// Only report counts for these collections. Serialization stays explicit.
impl fmt::Debug for NodeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeConfig")
            .field("peers", &self.peers.len())
            .field("interface_peers", &self.interface_peers.len())
            .field("listen", &self.listen.len())
            .field("multicast_interfaces", &self.multicast_interfaces)
            .field("allowed_public_keys", &self.allowed_public_keys.len())
            .field("if_name", &self.if_name)
            .field("if_mtu", &self.if_mtu)
            .field("node_info_privacy", &self.node_info_privacy)
            .finish_non_exhaustive()
    }
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self::generate()
    }
}

impl NodeConfig {
    /// Generate a new configuration with default values.
    /// This matches yggdrasil-go's GenerateConfig() behavior.
    pub fn generate() -> Self {
        let defaults = crate::get_defaults();
        let private_key = PrivateKey::generate();

        Self {
            private_key: Some(hex::encode(private_key.as_bytes())),
            private_key_path: None,
            peers: Vec::new(),
            interface_peers: HashMap::new(),
            listen: Vec::new(),
            admin_listen: String::new(), // Match yggdrasil-go: AdminListen is empty in genconf
            multicast_interfaces: defaults.default_multicast_interfaces,
            allowed_public_keys: Vec::new(),
            group_password: String::new(),
            if_name: defaults.default_if_name,
            if_mtu: defaults.default_if_mtu,
            log_lookups: false,
            node_info_privacy: false,
            node_info: Some(serde_json::json!({})), // Match yggdrasil-go: empty object
        }
    }

    /// Parse configuration from HJSON bytes.
    pub fn from_hjson(data: &[u8]) -> Result<Self, ConfigError> {
        // Handle BOM
        let data = Self::strip_bom(data);

        // Parse HJSON
        let text = std::str::from_utf8(data).map_err(|e| ConfigError::Parse(e.to_string()))?;
        let mut config: Self =
            serde_hjson::from_str(text).map_err(|e| ConfigError::Parse(e.to_string()))?;

        // Post-process
        config.postprocess()?;

        Ok(config)
    }

    /// Parse configuration from JSON bytes.
    pub fn from_json(data: &[u8]) -> Result<Self, ConfigError> {
        let mut config: Self =
            serde_json::from_slice(data).map_err(|e| ConfigError::Parse(e.to_string()))?;

        config.postprocess()?;

        Ok(config)
    }

    /// Serialize configuration to HJSON.
    pub fn to_hjson(&self) -> Result<String, ConfigError> {
        serde_hjson::to_string(self).map_err(|e| ConfigError::Serialize(e.to_string()))
    }

    /// Serialize configuration to JSON.
    pub fn to_json(&self) -> Result<String, ConfigError> {
        serde_json::to_string_pretty(self).map_err(|e| ConfigError::Serialize(e.to_string()))
    }

    /// Strip byte order mark if present.
    fn strip_bom(data: &[u8]) -> &[u8] {
        if data.len() >= 3 && &data[0..3] == b"\xEF\xBB\xBF" {
            &data[3..]
        } else if data.len() >= 2 {
            if &data[0..2] == b"\xFF\xFE" || &data[0..2] == b"\xFE\xFF" {
                // UTF-16 BOM - this would need proper handling
                tracing::warn!("UTF-16 encoded config files are not fully supported");
                data
            } else {
                data
            }
        } else {
            data
        }
    }

    /// Post-process the configuration after parsing.
    fn postprocess(&mut self) -> Result<(), ConfigError> {
        if let Some(path) = &self.private_key_path {
            let key = crate::key_file::load(path)?;
            self.private_key = Some(hex::encode(key.as_bytes()));
        } else if let Some(value) = self.private_key.as_deref().filter(|s| !s.is_empty()) {
            decode_inline_key(value, |_| "invalid private key length".into())?;
        } else {
            self.private_key = Some(hex::encode(PrivateKey::generate().as_bytes()));
        }
        Ok(())
    }

    /// Get the private key.
    pub fn get_private_key(&self) -> Result<PrivateKey, ConfigError> {
        let value = self.private_key.as_deref().ok_or(ConfigError::MissingKey)?;
        decode_inline_key(value, |error| format!("{error:?}"))
    }
}

// The editable public hex field must be checked on each access. Preserve
// the shorter parse-time length error and the detailed accessor error.
fn decode_inline_key(
    value: &str,
    describe: impl FnOnce(CryptoError) -> String,
) -> Result<PrivateKey, ConfigError> {
    let bytes = Zeroizing::new(
        hex::decode(value).map_err(|error| ConfigError::InvalidKey(error.to_string()))?,
    );
    PrivateKey::from_bytes(&bytes).map_err(|error| ConfigError::InvalidKey(describe(error)))
}

/// Configuration errors.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to parse configuration: {0}")]
    Parse(String),
    #[error("failed to serialize configuration: {0}")]
    Serialize(String),
    #[error("failed to read key file: {0}")]
    KeyFile(String),
    #[error("missing private key")]
    MissingKey,
    #[error("invalid private key: {0}")]
    InvalidKey(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_group_password_roundtrip() {
        let mut cfg = NodeConfig::generate();
        cfg.group_password = "secret".to_string();
        let json = serde_json::to_vec(&cfg).unwrap();
        let parsed = NodeConfig::from_json(&json).unwrap();
        assert_eq!(parsed.group_password, "secret");
    }

    #[test]
    fn test_invalid_private_key_length_rejected() {
        let json = br#"{"PrivateKey":"abcd"}"#;
        let err = NodeConfig::from_json(json).unwrap_err();
        assert!(err.to_string().contains("invalid private key length"));
    }
}
