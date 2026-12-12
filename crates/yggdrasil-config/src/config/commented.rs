//! The annotated startup sample has its own layout and historical field
//! omissions. Normalization uses the derived Serde format in the parent.
use super::{ConfigError, MulticastInterfaceConfig, NodeConfig};

// Keep ordinary HJSON values bare. Use JSON escapes for ambiguous or
// multiline strings so each value still occupies one line in the sample.
fn scalar(value: &str) -> Result<String, ConfigError> {
    let rendered = serde_hjson::to_string(&value)
        .map_err(|error| ConfigError::Serialize(error.to_string()))?;
    if rendered == value {
        Ok(rendered)
    } else {
        quoted(value)
    }
}

fn quoted(value: &str) -> Result<String, ConfigError> {
    serde_json::to_string(value).map_err(|error| ConfigError::Serialize(error.to_string()))
}

fn list(out: &mut String, indent: &str, values: &[String]) -> Result<(), ConfigError> {
    out.push('[');
    if !values.is_empty() {
        out.push('\n');
        for value in values {
            out.push_str(&format!("{indent}  {}\n", scalar(value)?));
        }
        out.push_str(indent);
    }
    out.push_str("]\n");
    Ok(())
}

fn interface(out: &mut String, config: &MulticastInterfaceConfig) -> Result<(), ConfigError> {
    let MulticastInterfaceConfig {
        regex,
        beacon,
        listen,
        port,
        priority,
        password,
    } = config;
    out.push_str("    {\n");
    out.push_str(&format!("      Regex: {}\n", scalar(regex)?));
    out.push_str(&format!("      Beacon: {beacon}\n      Listen: {listen}\n"));
    if *port != 0 {
        out.push_str(&format!("      Port: {port}\n"));
    }
    if *priority != 0 {
        out.push_str(&format!("      Priority: {priority}\n"));
    }
    out.push_str(&format!("      Password: {}\n", quoted(password)?));
    out.push_str("    }\n");
    Ok(())
}

impl NodeConfig {
    /// Serialize a commented HJSON sample, as in the configuration generator.
    /// The legacy sample embeds the resolved key and omits PrivateKeyPath
    /// and LogLookups. Use to_hjson or to_json for general serialization.
    pub fn to_hjson_with_comments(&self) -> Result<String, ConfigError> {
        // Review new schema fields here even when omitted from the sample.
        let Self {
            private_key,
            private_key_path: _,
            peers,
            interface_peers,
            listen,
            admin_listen,
            multicast_interfaces,
            allowed_public_keys,
            group_password,
            if_name,
            if_mtu,
            log_lookups: _,
            node_info_privacy,
            node_info,
        } = self;
        let mut out = String::from("{\n");
        if let Some(key) = private_key {
            out.push_str("  # Your private key. DO NOT share this with anyone!\n");
            out.push_str(&format!("  PrivateKey: {}\n", scalar(key)?));
        }
        out.push_str(
            r#"
  # List of outbound peer connection strings (e.g. tls://a.b.c.d:e or
  # socks://a.b.c.d:e/f.g.h.i:j). Connection strings can contain options,
  # see https://yggdrasil-network.github.io/configurationref.html#peers.
  # Yggdrasil has no concept of bootstrap nodes - all network traffic
  # will transit peer connections. Therefore make sure to only peer with
  # nearby nodes that have good connectivity and low latency. Avoid adding
  # peers to this list from distant countries as this will worsen your
  # node's connectivity and performance considerably.
  Peers: "#,
        );
        list(&mut out, "  ", peers)?;

        if !interface_peers.is_empty() {
            out.push_str(
                r#"
  # List of connection strings for outbound peer connections in URI format,
  # arranged by source interface, e.g. { "eth0": [ "tls://a.b.c.d:e" ] }.
  # You should only use this option if your machine is multi-homed and you
  # want to establish outbound peer connections on different interfaces.
  # Otherwise you should use "Peers".
  InterfacePeers:
  {
"#,
            );
            for (name, peers) in interface_peers {
                out.push_str("    ");
                let mut key = Vec::new();
                serde_hjson::ser::escape_key(&mut key, name)
                    .map_err(|error| ConfigError::Serialize(error.to_string()))?;
                out.push_str(
                    std::str::from_utf8(&key)
                        .map_err(|error| ConfigError::Serialize(error.to_string()))?,
                );
                out.push_str(": ");
                if peers.is_empty() {
                    // Interface lists have always used two lines, even when empty.
                    out.push_str("[\n    ]\n");
                } else {
                    list(&mut out, "    ", peers)?;
                }
            }
            out.push_str("  }\n");
        }

        out.push_str(
            r#"
  # Listen addresses for incoming connections. You will need to add
  # listeners in order to accept incoming peerings from non-local nodes.
  # This is not required if you wish to establish outbound peerings only.
  # Multicast peer discovery will work regardless of any listeners set
  # here. Each listener should be specified in URI format as above, e.g.
  # tls://0.0.0.0:0 or tls://[::]:0 to listen on all interfaces.
  Listen: "#,
        );
        list(&mut out, "  ", listen)?;
        out.push_str(
            r#"
  # Listen address for admin connections. Default is to listen for local
  # connections either on TCP/9001 or a UNIX socket depending on your
  # platform. Use this value for yggdrasilctl -endpoint=X. To disable
  # the admin socket, use the value "none" instead.
  AdminListen: "#,
        );
        out.push_str(&scalar(admin_listen)?);
        out.push('\n');
        out.push_str(
            r#"
  # Configuration for which interfaces multicast peer discovery should be
  # enabled on. Regex is a regular expression which is matched against an
  # interface name, and interfaces use the first configuration that they
  # match against. Beacon controls whether or not your node advertises its
  # presence to others, whereas Listen controls whether or not your node
  # listens out for and tries to connect to other advertising nodes. See
  # https://yggdrasil-network.github.io/configurationref.html#multicastinterfaces
  # for more supported options.
  MulticastInterfaces:
  [
"#,
        );
        for config in multicast_interfaces {
            interface(&mut out, config)?;
        }
        out.push_str("  ]\n");
        out.push_str(
            r#"
  # List of peer public keys to allow incoming peering connections
  # from. If left empty/undefined then all connections will be allowed
  # by default. This does not affect outgoing peerings, nor does it
  # affect link-local peers discovered via multicast.
  # WARNING: THIS IS NOT A FIREWALL and DOES NOT limit who can reach
  # open ports or services running on your machine, for that see the
  # GroupPassword option below.
  AllowedPublicKeys: "#,
        );
        list(&mut out, "  ", allowed_public_keys)?;
        out.push_str(&format!(
            r#"
  # Traffic is only allowed to/from nodes with the same group password.
  # If you want to form a private sub-network or ensure that other public
  # users cannot connect to your machines, choose a strong group password
  # and then configure the same password only with other group members.
  # If left empty or not specified, public connectivity will be permitted.
  # If specified, you WILL NOT be able to reach public services or hosts.
  # This option DOES NOT affect peering connections or traffic routing.
  GroupPassword: {}

  # Local network interface name for TUN adapter, or "auto" to select
  # an interface automatically, or "none" to run without TUN.
  IfName: {}

  # Maximum Transmission Unit (MTU) size for your local TUN interface.
  # Default is the largest supported size for your platform. The lowest
  # possible value is 1280.
  IfMTU: {if_mtu}

  # By default, nodeinfo contains some defaults including the platform,
  # architecture and Yggdrasil version. These can help when surveying
  # the network and diagnosing network routing problems. Enabling
  # nodeinfo privacy prevents this, so that only items specified in
  # "NodeInfo" are sent back if specified.
  NodeInfoPrivacy: {node_info_privacy}

  # Optional nodeinfo. This must be a {{ "key": "value", ... }} map
  # or set as null. This is entirely optional but, if set, is visible
  # to the whole network on request.
  NodeInfo: {}
}}
"#,
            quoted(group_password)?,
            scalar(if_name)?,
            node_info
                .as_ref()
                .map_or_else(|| "{}".to_string(), ToString::to_string)
        ));
        Ok(out)
    }
}
