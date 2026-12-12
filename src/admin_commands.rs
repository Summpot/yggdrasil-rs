//! Admin subcommands remain flat on the command line.
use anyhow::Result;
use clap::Subcommand;
use comfy_table::{Table, presets::UTF8_FULL_CONDENSED};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use yggdrasil::admin::AdminClient;

mod tables;

#[derive(Subcommand)]
pub enum AdminCommand {
    /// List available admin commands
    #[command(alias = "list")]
    AdminList {
        /// Output as JSON
        #[arg(short = 'j', long)]
        json: bool,
    },

    /// Get information about this node
    #[command(alias = "getself")]
    GetSelf {
        /// Output as JSON
        #[arg(short = 'j', long)]
        json: bool,
    },

    /// Get connected peers
    #[command(alias = "getpeers")]
    GetPeers {
        /// Output as JSON
        #[arg(short = 'j', long)]
        json: bool,

        /// Sort by field: default, cost, or uptime
        #[arg(short = 's', long)]
        sort: Option<String>,
    },

    /// Request nodeinfo from this node or a remote public key
    #[command(alias = "getnodeinfo")]
    GetNodeInfo {
        /// Remote public key (hex). Empty returns local nodeinfo.
        key: Option<String>,

        /// Output as JSON
        #[arg(short = 'j', long)]
        json: bool,
    },

    /// Get spanning tree
    #[command(alias = "gettree")]
    GetTree {
        /// Output as JSON
        #[arg(short = 'j', long)]
        json: bool,
    },

    /// Get known paths
    #[command(alias = "getpaths")]
    GetPaths {
        /// Output as JSON
        #[arg(short = 'j', long)]
        json: bool,
    },

    /// Get active sessions
    #[command(alias = "getsessions")]
    GetSessions {
        /// Output as JSON
        #[arg(short = 'j', long)]
        json: bool,
    },

    /// Get TUN interface status
    #[command(alias = "gettun")]
    GetTun {
        /// Output as JSON
        #[arg(short = 'j', long)]
        json: bool,
    },

    /// Add a peer
    #[command(alias = "addpeer")]
    AddPeer {
        /// Peer URI to add
        uri: String,

        /// Source interface
        #[arg(short = 'i', long)]
        interface: Option<String>,
    },

    /// Remove a peer
    #[command(alias = "removepeer")]
    RemovePeer {
        /// Peer URI to remove
        uri: String,

        /// Source interface
        #[arg(short = 'i', long)]
        interface: Option<String>,
    },

    /// Send a raw admin command
    Raw {
        /// Command name
        command: String,

        /// Arguments as key=value pairs
        #[arg(trailing_var_arg = true)]
        args: Vec<String>,
    },
}

impl AdminCommand {
    pub fn run(self, endpoint: &str) -> Result<()> {
        let client = AdminClient::new(endpoint);
        match self {
            Self::AdminList { json } => show(&client, "list", None, json, tables::list),
            Self::GetSelf { json } => show(&client, "getSelf", None, json, tables::get_self),
            Self::GetPeers { json, sort } => {
                let args = sort.filter(|s| !s.is_empty()).map(|s| json!({"sort":s}));
                show(&client, "getPeers", args, json, tables::get_peers)
            }
            Self::GetTree { json } => show(&client, "getTree", None, json, tables::get_tree),
            Self::GetPaths { json } => show(&client, "getPaths", None, json, tables::get_paths),
            Self::GetSessions { json } => {
                show(&client, "getSessions", None, json, tables::get_sessions)
            }
            Self::GetTun { json } => show(&client, "getTUN", None, json, tables::get_tun),
            Self::GetNodeInfo { key, json } => {
                let args = key.filter(|k| !k.is_empty()).map(|k| json!({"key":k}));
                let data = client.request("getNodeInfo", args)?.response;
                if json {
                    print_json(&data)?;
                } else if let Some(data) = data {
                    print_json(data.get("self").unwrap_or(&data))?;
                }
                Ok(())
            }
            Self::AddPeer { uri, interface } => {
                client.request("addPeer", Some(peer_args(uri, interface)))?;
                println!("Peer added successfully");
                Ok(())
            }
            Self::RemovePeer { uri, interface } => {
                client.request("removePeer", Some(peer_args(uri, interface)))?;
                println!("Peer removed successfully");
                Ok(())
            }
            Self::Raw { command, args } => {
                let mut fields = serde_json::Map::new();
                for arg in args {
                    if let Some((key, value)) = arg.split_once('=') {
                        fields.insert(key.to_owned(), Value::String(value.to_owned()));
                    }
                }
                let args = (!fields.is_empty()).then_some(Value::Object(fields));
                print_json(&client.request(&command, args)?.response)
            }
        }
    }
}

fn peer_args(uri: String, interface: Option<String>) -> Value {
    let mut args = json!({"uri":uri});
    if let Some(interface) = interface {
        args["interface"] = Value::String(interface);
    }
    args
}

fn print_json(data: &impl serde::Serialize) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(data)?);
    Ok(())
}

fn show<T: DeserializeOwned>(
    client: &AdminClient,
    command: &str,
    args: Option<Value>,
    json: bool,
    render: fn(&mut Table, T),
) -> Result<()> {
    let response = client.request(command, args)?.response;
    if json {
        // Raw replies can carry new or unknown fields.
        return print_json(&response);
    }
    if let Some(data) = response {
        let mut table = Table::new();
        table.load_preset(UTF8_FULL_CONDENSED);
        render(&mut table, serde_json::from_value(data)?);
        println!("{table}");
    }
    Ok(())
}
