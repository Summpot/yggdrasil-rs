//! Peer mutation, status snapshots and the public ordering of getPeers.

use std::cmp::Ordering;

use serde_json::{Value, json};
use yggdrasil_link::{LinkSummary, link::endpoint_for_log};

use super::{AdminContext, AdminServer, Reply};
use crate::admin::responses::{GetPeersResponse, PeerEntry};

pub(super) fn register(server: &AdminServer) {
    server.add_handler(
        "getPeers",
        "Show directly connected peers",
        vec!["sort"],
        list,
    );
    server.add_handler(
        "addPeer",
        "Add a peer to the peer list",
        vec!["uri", "interface"],
        add,
    );
    server.add_handler(
        "removePeer",
        "Remove a peer from the peer list",
        vec!["uri", "interface"],
        remove,
    );
}

fn uri(args: Option<&Value>) -> Result<&str, String> {
    args.and_then(|v| v.get("uri"))
        .and_then(Value::as_str)
        .ok_or_else(|| "uri required".into())
}

fn add(args: Option<Value>, ctx: &AdminContext) -> Reply {
    let uri = uri(args.as_ref())?;
    if uri.trim().is_empty() {
        return Err("uri required".into());
    }
    let interface = args
        .as_ref()
        .and_then(|v| v.get("interface"))
        .and_then(Value::as_str)
        .unwrap_or("");
    ctx.links
        .as_ref()
        .ok_or("links manager not initialised")?
        .spawn_persistent_peer(uri.to_owned(), interface.to_owned());
    tracing::info!(uri = %endpoint_for_log(uri), interface, "Adding peer");
    Ok(json!({}))
}

fn remove(args: Option<Value>, ctx: &AdminContext) -> Reply {
    let uri = uri(args.as_ref())?;
    let removed = ctx
        .links
        .as_ref()
        .ok_or("links manager not initialised")?
        .disconnect(uri)
        .map_err(|e| format!("failed to remove peer: {e}"))?;
    if !removed {
        return Err("peer not found".into());
    }
    tracing::info!(uri = %endpoint_for_log(uri), "Removing peer");
    Ok(json!({}))
}

fn list(args: Option<Value>, ctx: &AdminContext) -> Reply {
    let sort = args
        .as_ref()
        .and_then(|v| v.get("sort"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let mut peers = ctx
        .links
        .as_ref()
        .map(|links| links.get_links())
        .unwrap_or_default()
        .into_iter()
        .map(snapshot)
        .collect::<Vec<_>>();
    order(&mut peers, sort);
    GetPeersResponse { peers }.into_body()
}

fn snapshot(link: LinkSummary) -> PeerEntry {
    let info = link.info;
    PeerEntry {
        uri: info.uri,
        up: link.alive,
        inbound: !info.outbound,
        ip_address: info.remote_addr_v6,
        public_key: hex::encode(info.remote_key.as_bytes()),
        port: info.peer_port,
        uptime: info.established.elapsed().as_secs_f64(),
        latency: link.rtt_us,
        rx_bytes: link.rx_bytes,
        tx_bytes: link.tx_bytes,
        rx_rate: link.rx_rate,
        tx_rate: link.tx_rate,
        priority: u64::from(info.priority),
        cost: link.rtt_us,
        last_error: info.last_error.unwrap_or_default(),
        last_error_time: info
            .last_error_time
            .map(|t| t.elapsed().as_secs_f64())
            .unwrap_or(0.0),
    }
}

fn order(peers: &mut [PeerEntry], sort: &str) {
    let mode = sort.to_ascii_lowercase();
    peers.sort_by(|a, b| {
        let uptime = a.uptime.partial_cmp(&b.uptime).unwrap_or(Ordering::Equal);
        let identity = || {
            a.public_key
                .cmp(&b.public_key)
                .then_with(|| a.priority.cmp(&b.priority))
        };
        let cost = a.cost.cmp(&b.cost);
        match mode.as_str() {
            "uptime" => uptime.then_with(identity).then(cost),
            "cost" => cost.then_with(identity).then(uptime),
            _ => a
                .inbound
                .cmp(&b.inbound)
                .then_with(identity)
                .then(cost)
                .then(uptime),
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorting_keeps_direction_and_tiebreakers() {
        let make = |key: &str, inbound: bool, cost: u64, uptime: f64, priority: u64| {
            serde_json::from_value(json!({
                "key":key, "up":true, "inbound":inbound, "cost":cost, "uptime":uptime,
                "priority":priority
            }))
            .unwrap()
        };
        let mut peers = [
            make("b", false, 3, 2.0, 2),
            make("a", true, 1, 4.0, 0),
            make("b", false, 1, 1.0, 3),
            make("c", false, 2, 2.0, 1),
        ];
        for (sort, ids) in [
            ("", [2, 3, 1, 0]),
            ("COST", [0, 3, 1, 2]),
            ("UpTime", [3, 2, 1, 0]),
            ("unknown", [2, 3, 1, 0]),
        ] {
            order(&mut peers, sort);
            assert_eq!(peers.each_ref().map(|p| p.priority), ids);
        }
    }
}
