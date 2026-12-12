//! Selection rules for discovered operating system interfaces.

use network_interface::{Addr, NetworkInterface};
use yggdrasil_types::PublicKey;
use yggdrasil_wire::peering::peering_digest;

use super::{MulticastConfig, MulticastInterface};

impl MulticastInterface {
    pub(super) fn select(
        interface: NetworkInterface,
        config: &MulticastConfig,
        key: &PublicKey,
    ) -> Option<Self> {
        if interface.name.starts_with("lo") {
            return None;
        }
        let selected = config
            .interfaces
            .iter()
            .find(|item| (item.beacon || item.listen) && item.regex.is_match(&interface.name))?;
        let addrs: Vec<_> = interface
            .addr
            .into_iter()
            .filter_map(|addr| match addr {
                Addr::V6(v6) if v6.ip.is_unicast_link_local() => Some(v6.ip),
                _ => None,
            })
            .collect();
        if addrs.is_empty() {
            return None;
        }
        let password = selected.password.as_bytes();
        Some(Self {
            name: interface.name,
            index: interface.index,
            addrs,
            beacon: selected.beacon,
            listen: selected.listen,
            port: selected.port,
            priority: selected.priority,
            password: password.to_vec(),
            hash: peering_digest(password, key.as_bytes()).to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MulticastInterfaceConfig;

    #[test]
    fn first_enabled_match_supplies_all_properties_and_only_link_local_addresses() {
        let config = MulticastConfig::new(vec![
            MulticastInterfaceConfig::new(".*", false, false).unwrap(),
            MulticastInterfaceConfig::new("eth.*", true, false)
                .unwrap()
                .with_port(4321)
                .with_priority(5)
                .with_password("pw".into()),
            MulticastInterfaceConfig::all(),
        ]);
        let key = PublicKey::default();
        let make = |name: &str, ip: &str| {
            NetworkInterface::new_afinet6(name, ip.parse().unwrap(), None, None, 7)
        };
        for (name, ip) in [
            ("lo0", "fe80::1"),
            ("eth0", "::1"),
            ("eth0", "fe7f::1"),
            ("eth0", "fec0::1"),
        ] {
            assert!(MulticastInterface::select(make(name, ip), &config, &key).is_none());
        }
        let mut iface = make("eth0", "fe80::1");
        iface.addr.extend(make("eth0", "2001::1").addr);
        iface.addr.extend(make("eth0", "febf::1").addr);
        let selected = MulticastInterface::select(iface, &config, &key).unwrap();
        assert_eq!(selected.addrs.len(), 2);
        assert_eq!(selected.addrs[1].to_string(), "febf::1");
        assert_eq!(selected.port, 4321);
        assert_eq!(selected.priority, 5);
        assert_eq!(selected.password, b"pw");
        assert!(selected.beacon && !selected.listen);
        assert_eq!(selected.hash, peering_digest(b"pw", key.as_bytes()));
    }
}
