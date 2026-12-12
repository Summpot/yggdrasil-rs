//! Multicast configuration.

use regex::Regex;

/// Configuration for a specific multicast interface.
#[derive(Clone)]
pub struct MulticastInterfaceConfig {
    /// Compiled regular expression to match interface names.
    pub regex: Regex,
    /// Whether to send multicast beacons.
    pub beacon: bool,
    /// Whether to listen for multicast beacons.
    pub listen: bool,
    /// Port for the TLS listener (0 = random).
    pub port: u16,
    /// Priority for this interface.
    pub priority: u8,
    /// Password for multicast peers.
    pub password: String,
}

impl std::fmt::Debug for MulticastInterfaceConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MulticastInterfaceConfig")
            .field("regex", &self.regex)
            .field("beacon", &self.beacon)
            .field("listen", &self.listen)
            .field("port", &self.port)
            .field("priority", &self.priority)
            .finish_non_exhaustive()
    }
}

impl MulticastInterfaceConfig {
    /// Create a new multicast interface configuration.
    pub fn new(regex: &str, beacon: bool, listen: bool) -> Result<Self, regex::Error> {
        Ok(Self {
            regex: Regex::new(regex)?,
            beacon,
            listen,
            port: 0,
            priority: 0,
            password: String::new(),
        })
    }

    /// Create a configuration that matches all interfaces.
    pub fn all() -> Self {
        Self::new(".*", true, true).expect("valid wildcard regex")
    }

    /// Set the port.
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Set the priority.
    pub fn with_priority(mut self, priority: u8) -> Self {
        self.priority = priority;
        self
    }

    /// Set the password.
    pub fn with_password(mut self, password: String) -> Self {
        self.password = password;
        self
    }
}

/// Overall multicast configuration.
#[derive(Debug, Clone)]
pub struct MulticastConfig {
    /// Interface configurations.
    pub interfaces: Vec<MulticastInterfaceConfig>,
    /// Multicast group address.
    pub group_addr: String,
}

impl MulticastConfig {
    /// Use the standard group with the explicit interface list, including
    /// an empty list when discovery is disabled.
    pub fn new(interfaces: Vec<MulticastInterfaceConfig>) -> Self {
        Self {
            interfaces,
            group_addr: "[ff02::114]:9001".into(),
        }
    }
}

impl Default for MulticastConfig {
    fn default() -> Self {
        Self::new(vec![MulticastInterfaceConfig::all()])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_empty_selection_does_not_enable_discovery() {
        let none = MulticastConfig::new(Vec::new());
        let default = MulticastConfig::default();
        assert!(none.interfaces.is_empty());
        assert_eq!(default.interfaces.len(), 1);
        assert_eq!(none.group_addr, default.group_addr);
    }
}
