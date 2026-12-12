//! Interpret the configured allowlist when starting the network. Reading and
//! rewriting an existing configuration preserves its original entries.
use yggdrasil_types::{PublicKey, sizes::PUBLIC_KEY_SIZE};

use crate::NodeConfig;
use crate::config::ConfigError;

impl NodeConfig {
    /// Decode peer key restrictions. Only an explicitly empty list can mean
    /// unrestricted access. Mixed legacy lists still use all decodable keys.
    pub fn allowed_peer_keys(&self) -> Result<Vec<PublicKey>, ConfigError> {
        let keys: Vec<_> = self
            .allowed_public_keys
            .iter()
            .filter_map(|value| {
                let mut key = [0; PUBLIC_KEY_SIZE];
                hex::decode_to_slice(value, &mut key).ok()?;
                Some(PublicKey::from(key))
            })
            .collect();
        if keys.is_empty() && !self.allowed_public_keys.is_empty() {
            return Err(ConfigError::Parse(
                "AllowedPublicKeys contains no correctly encoded peer keys".into(),
            ));
        }
        Ok(keys)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_empty_list_disables_filtering() {
        let mut config = NodeConfig::default();
        assert!(config.allowed_peer_keys().unwrap().is_empty());
        config.allowed_public_keys = vec!["".into(), "AB".into(), "xx".repeat(32)];
        assert!(config.allowed_peer_keys().is_err());
        config
            .allowed_public_keys
            .extend(["AB".repeat(32), "cd".repeat(32)]);
        assert_eq!(
            config.allowed_peer_keys().unwrap(),
            vec![PublicKey::from([0xab; 32]), PublicKey::from([0xcd; 32])]
        );
    }
}
