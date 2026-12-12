use yggdrasil_multicast::{
    MulticastAdvertisement, MulticastConfig, MulticastInterface, MulticastInterfaceConfig,
    PeerDiscoveredEvent,
};
use yggdrasil_types::PublicKey;

#[test]
fn discovery_debug_omits_passwords_and_authentication_digests() {
    let key = PublicKey::from([7; 32]);
    let password = "local-only";
    let iface = MulticastInterfaceConfig::all().with_password(password.into());
    let config = MulticastConfig::new(vec![iface]);
    let interface = MulticastInterface {
        name: "test".into(),
        index: 1,
        addrs: vec![],
        beacon: true,
        listen: true,
        port: 321,
        priority: 3,
        password: password.as_bytes().to_vec(),
        hash: vec![71; 64],
    };
    let ad = MulticastAdvertisement::new(&key, 321, interface.hash.clone());
    let event = PeerDiscoveredEvent {
        public_key: key,
        addr: "[::1]:321".parse().unwrap(),
        interface: "test".into(),
        priority: 3,
        password: password.into(),
    };
    let text = format!("{config:?} {interface:?} {ad:?} {event:?}");
    assert!(!text.contains(password));
    assert!(!text.contains(&format!("{:?}", interface.password)));
    assert!(!text.contains(&format!("{:?}", interface.hash)));
    assert!(text.contains("test"));
    assert_eq!(event.password, password);
    assert!(ad.to_bytes().ends_with(&interface.hash));
}
