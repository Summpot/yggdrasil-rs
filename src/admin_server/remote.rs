//! Commands whose replies can arrive later over the session protocol.

use serde_json::{Value, json};
use yggdrasil_types::{PublicKey, sizes::PUBLIC_KEY_SIZE};

use super::Reply;
use crate::{Core, nodeinfo::Query};

pub(super) const QUERIES: [(&str, &str, Query); 4] = [
    (
        "getnodeinfo",
        "Request nodeinfo from a remote node by its public key",
        Query::NodeInfo,
    ),
    ("debug_remotegetself", "Debug use only", Query::DebugSelf),
    ("debug_remotegetpeers", "Debug use only", Query::DebugPeers),
    ("debug_remotegettree", "Debug use only", Query::DebugTree),
];

pub(super) async fn handle(core: &Core, query: Query, arguments: Option<&Value>) -> Reply {
    let key = arguments
        .and_then(|v| v.get("key"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    if query == Query::NodeInfo {
        let local = hex::encode(core.public_key().as_bytes());
        if key.is_empty() || key.eq_ignore_ascii_case(&local) {
            return Ok(json!({ (local): core.node_info() }));
        }
    }

    let bytes = hex::decode(key).map_err(|e| format!("failed to decode public key: {e}"))?;
    if bytes.len() != PUBLIC_KEY_SIZE {
        return Err("invalid public key length".into());
    }
    let pk = PublicKey::from_bytes(&bytes).map_err(|e| e.to_string())?;
    let value = match query {
        Query::NodeInfo => {
            // Preserve the spelling of a caller-supplied remote key.
            let info = core.request_remote_nodeinfo(pk).await?;
            return Ok(json!({ (key): info }));
        }
        Query::DebugSelf => core.request_debug_self(pk).await?,
        Query::DebugPeers => keys(&core.request_debug_peers(pk).await?),
        Query::DebugTree => keys(&core.request_debug_tree(pk).await?),
    };
    let address = yggdrasil_address::addr_for_key(&pk)
        .map(|a| a.to_string())
        .unwrap_or_default();
    Ok(json!({ (address): value }))
}

fn keys(bytes: &[u8]) -> Value {
    let keys: Vec<_> = bytes
        .chunks_exact(PUBLIC_KEY_SIZE)
        .map(hex::encode)
        .collect();
    json!({ "keys": keys })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignores_incomplete_trailing_key() {
        let data = [7; PUBLIC_KEY_SIZE + 3];
        assert_eq!(keys(&data), json!({"keys":["07".repeat(PUBLIC_KEY_SIZE)]}));
    }
}
