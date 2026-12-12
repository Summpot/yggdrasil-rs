//! The annotated sample is also used for initial service configuration.
use serde_json::json;
use yggdrasil_config::{MulticastInterfaceConfig, NodeConfig};

#[test]
fn ordinary_values_keep_the_sample_layout_and_legacy_omissions() {
    let mut config = NodeConfig::generate();
    config.private_key = Some("ab".repeat(64));
    config.private_key_path = Some("file.pem".into());
    config.log_lookups = true;
    config.peers = vec!["tls://one:1".into(), "ws://two:2/".into()];
    config
        .interface_peers
        .insert("eth0".into(), vec!["tcp://three:3".into()]);
    config.listen = vec!["tcp://[::]:0".into()];
    config.admin_listen = "none".into();
    config.multicast_interfaces = vec![MulticastInterfaceConfig {
        port: 1234,
        priority: 5,
        password: "local".into(),
        ..Default::default()
    }];
    config.group_password = "team".into();
    config.if_name = "auto".into();
    config.node_info = Some(json!({"name":"test"}));

    let text = config.to_hjson_with_comments().unwrap();
    let fields = text
        .lines()
        .filter(|line| !line.is_empty() && !line.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    let expected = r#"{
  PrivateKey: KEY
  Peers: [
    tls://one:1
    ws://two:2/
  ]
  InterfacePeers:
  {
    eth0: [
      tcp://three:3
    ]
  }
  Listen: [
    tcp://[::]:0
  ]
  AdminListen: none
  MulticastInterfaces:
  [
    {
      Regex: .*
      Beacon: true
      Listen: true
      Port: 1234
      Priority: 5
      Password: "local"
    }
  ]
  AllowedPublicKeys: []
  GroupPassword: "team"
  IfName: auto
  IfMTU: 65535
  NodeInfoPrivacy: false
  NodeInfo: {"name":"test"}
}"#;
    assert_eq!(fields, expected.replace("KEY", &"ab".repeat(64)));
    assert!(text.contains("DO NOT share this with anyone!"));
    config.interface_peers.get_mut("eth0").unwrap().clear();
    assert!(
        config
            .to_hjson_with_comments()
            .unwrap()
            .contains("    eth0: [\n    ]\n")
    );
    config.private_key_path = None;
    config.log_lookups = false;
    assert_roundtrip(&config);
}

fn assert_roundtrip(config: &NodeConfig) {
    let text = config.to_hjson_with_comments().unwrap();
    let parsed = NodeConfig::from_hjson(text.as_bytes()).unwrap();
    assert_eq!(
        serde_json::to_value(parsed).unwrap(),
        serde_json::to_value(config).unwrap()
    );
}

#[test]
fn credentials_do_not_become_escapes_or_additional_settings() {
    let mut config = NodeConfig::generate();
    config.private_key = Some("ab".repeat(64));
    for value in [
        r#"pass\new"#,
        "\"quoted\"",
        "line1\nline2",
        "\u{0000}",
        "空 格\\\t",
    ] {
        config.group_password = value.to_string();
        config.multicast_interfaces[0].password = value.to_string();
        assert_roundtrip(&config);
    }
}

#[test]
fn nontrivial_hjson_strings_stay_strings() {
    let mut config = NodeConfig::generate();
    config.private_key = Some("ab".repeat(64));
    let values = [
        "",
        " foo ",
        "[a-z]+",
        "#comment",
        "true",
        "null",
        "7",
        "\"quoted\"",
        "line\n2",
        "NIC #0",
    ];
    config.interface_peers.insert(
        "tunnel: #1".into(),
        values.iter().map(|s| s.to_string()).collect(),
    );
    for value in values {
        config.if_name = value.into();
        config.admin_listen = value.into();
        config.multicast_interfaces[0].regex = value.into();
        config.peers = vec![value.into()];
        config.listen = vec![value.into()];
        config.allowed_public_keys = vec![value.into()];
        assert_roundtrip(&config);
    }
}
