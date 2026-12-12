//! Owned admin snapshots. Release router locks before encoding and sorting.

use super::{AdminServer, body};
use crate::{
    VERSION,
    admin::responses::{
        GetPathsResponse, GetSelfResponse, GetSessionsResponse, GetTreeResponse, PathEntry,
        SessionEntry, TreeEntry,
    },
};
use yggdrasil_types::PublicKey;

fn address(key: &PublicKey) -> String {
    yggdrasil_address::addr_for_key(key)
        .map(|addr| addr.to_string())
        .unwrap_or_default()
}

pub(super) fn register(server: &AdminServer) {
    server.add_handler(
        "getSelf",
        "Show details about this node",
        vec![],
        |_, ctx| {
            let core = &ctx.core;
            let routing_entries = ctx
                .router
                .as_ref()
                .map(|r| r.read().routing_entry_count())
                .unwrap_or(0);
            body(GetSelfResponse {
                build_name: "yggdrasil".into(),
                build_version: VERSION.into(),
                public_key: hex::encode(core.public_key().as_bytes()),
                ip_address: core.address().to_string(),
                // Preserve the getSelf response's historical extra suffix.
                subnet: format!(
                    "{}/{}",
                    core.subnet(),
                    yggdrasil_address::Subnet::PREFIX_LEN
                ),
                routing_entries,
            })
        },
    );

    server.add_handler("getTree", "Show known Tree entries", vec![], |_, ctx| {
        let entries = ctx
            .router
            .as_ref()
            .map(|r| r.read().tree_entries())
            .unwrap_or_default();
        let mut tree: Vec<_> = entries
            .into_iter()
            .map(|(key, parent, sequence)| TreeEntry {
                ip_address: address(&key),
                public_key: hex::encode(key.as_bytes()),
                parent: hex::encode(parent.as_bytes()),
                sequence,
            })
            .collect();
        tree.sort_by(|a, b| a.public_key.cmp(&b.public_key));
        body(GetTreeResponse { tree })
    });

    server.add_handler(
        "getPaths",
        "Show established paths through this node",
        vec![],
        |_, ctx| {
            let entries = ctx
                .router
                .as_ref()
                .map(|r| r.read().path_entries())
                .unwrap_or_default();
            let mut paths: Vec<_> = entries
                .into_iter()
                .map(|(key, path, sequence)| PathEntry {
                    ip_address: address(&key),
                    public_key: hex::encode(key.as_bytes()),
                    path,
                    sequence,
                })
                .collect();
            paths.sort_by(|a, b| a.public_key.cmp(&b.public_key));
            body(GetPathsResponse { paths })
        },
    );

    server.add_handler(
        "getSessions",
        "Show established traffic sessions with remote nodes",
        vec![],
        |_, ctx| {
            let sessions = ctx
                .core
                .sessions()
                .list_sessions()
                .into_iter()
                .map(|s| SessionEntry {
                    public_key: hex::encode(s.peer.as_bytes()),
                    ip_address: address(&s.peer),
                    uptime: s.since.elapsed().as_secs_f64(),
                    rx_bytes: s.rx_bytes,
                    tx_bytes: s.tx_bytes,
                })
                .collect();
            body(GetSessionsResponse { sessions })
        },
    );
}
