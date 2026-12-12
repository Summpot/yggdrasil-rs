//! Platform-specific default values.

use crate::MulticastInterfaceConfig;

/// Platform-specific defaults.
#[derive(Debug, Clone)]
pub struct Defaults {
    /// Default admin listen address.
    pub default_admin_listen: String,
    /// Default multicast interfaces.
    pub default_multicast_interfaces: Vec<MulticastInterfaceConfig>,
    /// Default TUN interface name.
    pub default_if_name: String,
    /// Default MTU.
    pub default_if_mtu: u64,
}

/// Get platform-specific defaults.
pub fn get_defaults() -> Defaults {
    let admin = if cfg!(target_os = "linux") {
        "unix:///var/run/yggdrasil.sock"
    } else if cfg!(target_os = "macos") {
        "unix:///var/run/yggdrasil/yggdrasil.sock"
    } else {
        "tcp://localhost:9001"
    };
    let mut interface = MulticastInterfaceConfig::default();
    if cfg!(target_os = "macos") {
        interface.regex = "en.*".into();
    }
    Defaults {
        default_admin_listen: admin.into(),
        default_multicast_interfaces: vec![interface],
        default_if_name: if cfg!(windows) { "Yggdrasil" } else { "auto" }.into(),
        default_if_mtu: u16::MAX.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NodeConfig;

    #[test]
    fn platform_defaults_differ_from_missing_fields_in_old_files() {
        let defaults = get_defaults();
        let generated = NodeConfig::generate();
        assert_eq!(defaults.default_if_mtu, 65535);
        assert_eq!(generated.if_mtu, defaults.default_if_mtu);
        assert_eq!(
            generated.if_name,
            if cfg!(windows) { "Yggdrasil" } else { "auto" }
        );
        assert!(generated.admin_listen.is_empty());
        let admin = match std::env::consts::OS {
            "linux" => "unix:///var/run/yggdrasil.sock",
            "macos" => "unix:///var/run/yggdrasil/yggdrasil.sock",
            _ => "tcp://localhost:9001",
        };
        assert_eq!(defaults.default_admin_listen, admin);
        assert_eq!(generated.multicast_interfaces.len(), 1);
        let iface = &generated.multicast_interfaces[0];
        assert_eq!(
            iface.regex,
            if cfg!(target_os = "macos") {
                "en.*"
            } else {
                ".*"
            }
        );
        assert!(iface.beacon && iface.listen);

        let parsed = NodeConfig::from_json(br#"{"MulticastInterfaces":[{}]}"#).unwrap();
        assert_eq!(parsed.if_mtu, 0);
        assert!(parsed.if_name.is_empty());
        let iface = &parsed.multicast_interfaces[0];
        assert!(iface.regex.is_empty());
        assert!(!iface.beacon && !iface.listen);
    }
}
