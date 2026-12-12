//! Human-readable output for typed admin replies.
use comfy_table::Table;
use yggdrasil::admin::responses;

pub(super) fn list(table: &mut Table, list: responses::ListResponse) {
    table.set_header(vec!["Command", "Arguments", "Description"]);

    for entry in list.list {
        let args = entry
            .fields
            .iter()
            .map(|f| format!("{}=...", f))
            .collect::<Vec<_>>()
            .join(", ");
        table.add_row(vec![entry.command, args, entry.description]);
    }
}

pub(super) fn get_self(table: &mut Table, info: responses::GetSelfResponse) {
    table.add_row(vec!["Build name:", &info.build_name]);
    table.add_row(vec!["Build version:", &info.build_version]);
    table.add_row(vec!["IPv6 address:", &info.ip_address]);
    table.add_row(vec!["IPv6 subnet:", &info.subnet]);
    table.add_row(vec!["Routing entries:", &info.routing_entries.to_string()]);
    table.add_row(vec!["Public key:", &info.public_key]);
}

pub(super) fn get_peers(table: &mut Table, peers: responses::GetPeersResponse) {
    table.set_header(vec!["URI", "State", "Dir", "IP Address", "Uptime", "RTT"]);

    for peer in peers.peers {
        let state = if peer.up { "Up" } else { "Down" };
        let dir = if peer.inbound { "In" } else { "Out" };
        let rtt = if peer.latency > 0 {
            format!("{:.2}ms", peer.latency as f64 / 1000.0)
        } else {
            "-".to_string()
        };
        let uptime = format_duration(peer.uptime as u64);

        table.add_row(vec![
            peer.uri,
            state.to_string(),
            dir.to_string(),
            peer.ip_address,
            uptime,
            rtt,
        ]);
    }
}

pub(super) fn get_tree(table: &mut Table, tree: responses::GetTreeResponse) {
    table.set_header(vec!["Public Key", "IP Address", "Parent", "Sequence"]);

    for entry in tree.tree {
        table.add_row(vec![
            entry.public_key,
            entry.ip_address,
            entry.parent,
            entry.sequence.to_string(),
        ]);
    }
}

pub(super) fn get_paths(table: &mut Table, paths: responses::GetPathsResponse) {
    table.set_header(vec!["Public Key", "IP Address", "Path", "Sequence"]);

    for entry in paths.paths {
        let path_str = format!("{:?}", entry.path);
        table.add_row(vec![
            entry.public_key,
            entry.ip_address,
            path_str,
            entry.sequence.to_string(),
        ]);
    }
}

pub(super) fn get_sessions(table: &mut Table, sessions: responses::GetSessionsResponse) {
    table.set_header(vec!["Public Key", "IP Address", "Uptime", "RX", "TX"]);

    for entry in sessions.sessions {
        table.add_row(vec![
            entry.public_key,
            entry.ip_address,
            format_duration(entry.uptime as u64),
            format_bytes(entry.rx_bytes),
            format_bytes(entry.tx_bytes),
        ]);
    }
}

pub(super) fn get_tun(table: &mut Table, tun: responses::GetTUNResponse) {
    table.add_row(vec!["TUN enabled:", &tun.enabled.to_string()]);
    if tun.enabled {
        table.add_row(vec!["Interface name:", &tun.name]);
        table.add_row(vec!["MTU:", &tun.mtu.to_string()]);
    }
}

/// Format duration in seconds to human-readable string
fn format_duration(seconds: u64) -> String {
    let hours = seconds / 3600;
    let minutes = (seconds % 3600) / 60;
    let secs = seconds % 60;

    if hours > 0 {
        format!("{}h{}m{}s", hours, minutes, secs)
    } else if minutes > 0 {
        format!("{}m{}s", minutes, secs)
    } else {
        format!("{}s", secs)
    }
}

/// Format bytes to human-readable string
fn format_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;

    if bytes >= GB {
        format!("{:.2} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.2} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.2} KB", bytes as f64 / KB as f64)
    } else {
        format!("{} B", bytes)
    }
}
