//! Attach live daemon state to the admin commands and session debug replies.
use crate::routing::RoutingRuntime;
use anyhow::Result;
use std::sync::Arc;
use yggdrasil::{AdminServer, Core, MulticastInterfaceState, NodeConfig};
use yggdrasil_config::get_defaults;
use yggdrasil_link::Links;
use yggdrasil_multicast::Multicast;

pub(super) async fn start(
    config: &NodeConfig,
    core: &Arc<Core>,
) -> Result<Option<Arc<AdminServer>>> {
    let listen = if config.admin_listen.is_empty() {
        get_defaults().default_admin_listen
    } else {
        config.admin_listen.clone()
    };
    if listen.is_empty() || listen == "none" {
        tracing::debug!("Admin socket disabled");
        return Ok(None);
    }
    let server = Arc::new(AdminServer::new(&listen, Arc::clone(core)));
    server.setup_handlers();
    server.start().await?;
    tracing::info!(%listen, "Admin socket started");
    Ok(Some(server))
}

pub(super) fn attach(
    admin: &AdminServer,
    routing: &Arc<RoutingRuntime>,
    links: Option<&Arc<Links>>,
) {
    if let Some(links) = links {
        admin.set_links(Arc::clone(links));
    }
    admin.set_router(routing.router());
    let routing_admin = Arc::clone(routing);
    let links_admin = links.cloned();
    routing.core().set_debug_sources(
        Arc::new(move || {
            let router = routing_admin.router();
            let entries = router.read().routing_entry_count();
            serde_json::json!({
                "key": hex::encode(routing_admin.core().public_key().as_bytes()),
                "routing_entries": entries.to_string(),
            })
        }),
        Arc::new(move || {
            links_admin
                .as_ref()
                .map(|l| {
                    l.get_links()
                        .into_iter()
                        .filter(|s| s.alive)
                        .map(|s| s.info.remote_key)
                        .collect()
                })
                .unwrap_or_default()
        }),
        {
            let routing_admin = Arc::clone(routing);
            Arc::new(move || {
                routing_admin
                    .router()
                    .read()
                    .tree_entries()
                    .into_iter()
                    .map(|(k, _, _)| k)
                    .collect()
            })
        },
    );
}
pub(super) fn publish_interfaces(admin: &AdminServer, mc: &Multicast) {
    let ifaces = mc
        .interfaces()
        .into_iter()
        .map(|(name, iface)| {
            let address = iface
                .addrs
                .first()
                .map(|a| format!("[{}]:{}", a, iface.port))
                .unwrap_or_else(|| "-".to_string());
            MulticastInterfaceState {
                name,
                address,
                beacon: iface.beacon,
                listen: iface.listen,
                password: !iface.password.is_empty(),
            }
        })
        .collect();
    admin.set_multicast_interfaces(ifaces);
}
