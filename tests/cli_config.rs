//! Exercise the actual binary. The key is the first public test vector from RFC 8032.
use std::io::Write;
use std::process::{Command, Output, Stdio};

use serde_json::json;

const KEY: &str = concat!(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
);

fn run(args: &[&str], input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_yggdrasil"))
        .args(args)
        .env_remove("RUST_LOG")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn output(args: &[&str]) -> String {
    let config = json!({"PrivateKey": KEY, "GroupPassword": "test", "NodeInfo": {"x": 3}});
    let result = run(args, &config.to_string());
    assert!(
        result.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).unwrap()
}

#[test]
fn key_export_is_identical_pkcs8_in_both_modes() {
    let pem = concat!(
        "-----BEGIN PRIVATE KEY-----\n",
        "MC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g\n",
        "-----END PRIVATE KEY-----\n",
    );
    assert_eq!(output(&["export-key"]), pem);
    assert_eq!(output(&["compat", "-useconf", "-exportkey"]), pem);
}

#[test]
fn info_preserves_labels_aliases_and_legacy_precedence() {
    let address = "200:514a:cffc:fa9d:ea90:5568:258:6d37";
    // Existing CLI appends the prefix length to Subnet's CIDR display.
    let subnet = "300:514a:cffc:fa9d:0:0:0:0/64/64";
    let public = &KEY[64..];
    assert_eq!(
        output(&["info"]),
        format!("Address: {address}\nSubnet:  {subnet}\nPublic key: {public}\n")
    );
    assert_eq!(
        output(&["nodeinfo", "-a", "-s", "--publickey"]),
        format!("{address}\n{subnet}\n{public}\n")
    );
    assert_eq!(
        output(&["compat", "-useconf", "-subnet", "-address"]),
        format!("{address}\n")
    );
    assert_eq!(
        output(&["compat", "--useconf", "--subnet"]),
        format!("{subnet}\n")
    );
    assert_eq!(
        output(&["compat", "-useconf", "-publickey"]),
        format!("{public}\n")
    );
}

#[test]
fn normalization_and_invalid_config_keep_mode_specific_behavior() {
    let modern = output(&["normalize-config", "-j"]);
    assert_eq!(
        modern,
        output(&["compat", "-useconf", "-normaliseconf", "-json"])
    );
    let parsed: serde_json::Value = serde_json::from_str(&modern).unwrap();
    assert_eq!(
        parsed,
        json!({
            "PrivateKey": KEY, "GroupPassword": "test", "NodeInfo": {"x": 3},
            "Peers": [], "Listen": [], "MulticastInterfaces": [],
            "AllowedPublicKeys": [], "IfName": "", "IfMTU": 0, "NodeInfoPrivacy": false,
        })
    );
    assert_eq!(
        output(&["normaliseconf"]),
        output(&["compat", "-useconf", "-normaliseconf"])
    );

    for (args, prefix) in [
        (&["exportkey"][..], "Error: "),
        (
            &["compat", "-useconf", "-exportkey"][..],
            "Failed to parse config: ",
        ),
    ] {
        let result = run(args, r#"{"PrivateKey":"abcd"}"#);
        assert_eq!(result.status.code(), Some(1));
        assert!(result.stdout.is_empty());
        assert_eq!(
            String::from_utf8(result.stderr).unwrap(),
            format!("{prefix}invalid private key: invalid private key length\n")
        );
    }
}

#[test]
fn legacy_flags_preserve_priority_and_ignored_values() {
    let version = run(&["compat", "-genconf", "--version", "-useconf"], "");
    assert!(version.status.success());
    assert_eq!(
        String::from_utf8(version.stdout).unwrap(),
        format!(
            "Build name: yggdrasil\nBuild version: {}\n",
            yggdrasil::VERSION
        )
    );
    assert_eq!(
        output(&[
            "compat",
            "-logto",
            "-version",
            "-unknown",
            "-exportkey",
            "-normaliseconf",
            "-publickey",
            "--useconf"
        ]),
        format!("{}\n", &KEY[64..])
    );
    assert_eq!(
        output(&[
            "compat",
            "-useconffile",
            "unused",
            "-autoconf",
            "--useconf",
            "--exportkey"
        ]),
        output(&["exportkey"])
    );
    let missing = run(&["compat", "-publickey", "-useconffile"], "");
    assert_eq!(missing.status.code(), Some(1));
    assert_eq!(
        missing.stderr,
        b"Error: You need to specify some config data using -useconf or -useconffile.\n"
    );
    let usage = run(&["compat", "-unrecognized"], "");
    assert!(usage.status.success());
    assert!(usage.stdout.starts_with(b"Usage:\n"));
}

#[test]
fn generated_configs_are_readable_in_both_modes() {
    for args in [
        &["generate-config"][..],
        &["genconf", "--json"],
        &["compat", "-genconf"],
        &["compat", "-genconf", "-json"],
    ] {
        let output = run(args, "");
        assert!(output.status.success());
        let config = yggdrasil::NodeConfig::from_hjson(&output.stdout).unwrap();
        assert_eq!(config.if_mtu, 65535);
        assert!(config.get_private_key().is_ok());
        assert!(config.admin_listen.is_empty());
    }
}

#[test]
fn an_invalid_nonempty_allowlist_cannot_start_an_unrestricted_listener() {
    // An invalid admin port bounds the test even if validation is moved too late.
    let input = json!({
        "PrivateKey": KEY, "AllowedPublicKeys": ["bad-key", "01"],
        "MulticastInterfaces": [], "IfName": "none", "AdminListen": "tcp://127.0.0.1:99999"
    });
    for args in [["run", "--stdin"], ["compat", "-useconf"]] {
        let result = run(&args, &input.to_string());
        assert_eq!(result.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&result.stderr).contains("AllowedPublicKeys"));
        assert!(!String::from_utf8_lossy(&result.stdout).contains("Starting Yggdrasil"));
    }

    // Editing or normalizing an existing file must still round-trip its data.
    let normalized = run(&["normalize-config", "--json"], &input.to_string());
    assert!(normalized.status.success());
    let body: serde_json::Value = serde_json::from_slice(&normalized.stdout).unwrap();
    assert_eq!(body["AllowedPublicKeys"], input["AllowedPublicKeys"]);
}
