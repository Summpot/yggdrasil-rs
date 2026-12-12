//! RFC 8032 test seed wrapped in the daemon's existing PKCS#8 output.
use serde_json::json;
use std::fs;
use yggdrasil_config::NodeConfig;

const KEY: &str = concat!(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
);
const BODY: &str = "MC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g";
fn wrap(body: &str) -> String {
    format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n")
}

#[test]
fn file_overrides_inline_key_and_accepts_legacy_encoding() {
    let dir = std::env::temp_dir().join(format!("ygg-key-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("key.pem");
    let config = json!({"PrivateKey":"not-hex", "PrivateKeyPath":path}).to_string();
    let parse = || NodeConfig::from_hjson(config.as_bytes());
    for body in [
        BODY.to_string(),
        format!("{}\r\n\t{}", &BODY[..37], &BODY[37..]),
        format!("{BODY}=ignored-trailer!"),
        format!("{BODY}a"),
        format!("AAAA{BODY}"),
    ] {
        fs::write(&path, wrap(&body)).unwrap();
        let parsed = parse().unwrap();
        assert_eq!(parsed.private_key.as_deref(), Some(KEY));
        assert_eq!(parsed.private_key_path.as_ref(), Some(&path));
    }
    for (text, msg) in [
        ("bad".into(), "No PRIVATE KEY header found"),
        (
            "-----BEGIN PRIVATE KEY-----".into(),
            "No PRIVATE KEY footer found",
        ),
        (wrap("AA"), "PKCS8 data too short"),
        (
            wrap(&format!("{BODY}!")),
            "Invalid base64: Invalid base64 character: !",
        ),
    ] {
        fs::write(&path, text).unwrap();
        assert_eq!(
            parse().unwrap_err().to_string(),
            format!("failed to read key file: {msg}")
        );
    }
    fs::remove_file(path).unwrap();
    fs::remove_dir(dir).unwrap();
}

#[test]
fn key_generation_and_hex_validation_preserve_input_rules() {
    for input in ["{}", r#"{"PrivateKey":""}"#] {
        let config = NodeConfig::from_json(input.as_bytes()).unwrap();
        assert_eq!(config.private_key.as_ref().unwrap().len(), 128);
        assert!(config.get_private_key().is_ok());
    }
    let input = json!({"PrivateKey":KEY.to_uppercase()}).to_string();
    let raw = [b"\xef\xbb\xbf".as_slice(), input.as_bytes()].concat();
    let config = NodeConfig::from_hjson(&raw).unwrap();
    assert_eq!(config.private_key.unwrap(), KEY.to_uppercase());
    let err = NodeConfig::from_hjson(br#"{"PrivateKey":"01"}"#).unwrap_err();
    assert_eq!(
        err.to_string(),
        "invalid private key: invalid private key length"
    );
}

#[test]
fn debug_hides_credentials_but_explicit_serialization_keeps_them() {
    let raw = json!({
        "PrivateKey": KEY, "GroupPassword":"group-secret",
        "MulticastInterfaces": [{"Password":"multicast-secret"}],
        "Peers":["socks://user:proxy-secret@localhost:1080/peer:1"],
        "InterfacePeers":{"eth0":["tls://test:1?password=peer-secret"]},
        "Listen":["tcp://localhost:0?password=listen-secret"]
    });
    let config = NodeConfig::from_json(raw.to_string().as_bytes()).unwrap();
    let text = format!("{config:?} {:?}", config.multicast_interfaces[0]);
    let json = config.to_json().unwrap();
    for secret in [
        KEY,
        "group-secret",
        "multicast-secret",
        "proxy-secret",
        "peer-secret",
        "listen-secret",
    ] {
        assert!(!text.contains(secret));
        assert!(json.contains(secret));
    }
}

#[test]
fn edited_key_errors_keep_the_public_accessor_diagnostics() {
    let mut config = NodeConfig::generate();
    config.private_key = Some("01".to_string());
    assert_eq!(
        config.get_private_key().unwrap_err().to_string(),
        "invalid private key: InvalidKeyLength { expected: 64, actual: 1 }"
    );
    config.private_key = None;
    assert_eq!(
        config.get_private_key().unwrap_err().to_string(),
        "missing private key"
    );
}
