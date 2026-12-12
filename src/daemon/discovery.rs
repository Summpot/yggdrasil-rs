//! Map discovery configuration and dial the peers it finds.
use std::sync::Arc;
use yggdrasil::{Core, NodeConfig};
use yggdrasil_link::{LinkType, Links, LinksListenerFactory};
use yggdrasil_multicast::{
    Multicast, MulticastConfig, MulticastInterfaceConfig as MulticastIfaceConfig,
};

pub(super) async fn start(
    config: &NodeConfig,
    core: &Arc<Core>,
    links: Option<&Arc<Links>>,
) -> Option<Arc<Multicast>> {
    // Build multicast config from node config
    let mut interfaces = Vec::new();

    for iface_cfg in &config.multicast_interfaces {
        match MulticastIfaceConfig::new(&iface_cfg.regex, iface_cfg.beacon, iface_cfg.listen) {
            Ok(cfg) => {
                let cfg = cfg
                    .with_port(iface_cfg.port)
                    .with_priority(iface_cfg.priority as u8)
                    .with_password(iface_cfg.password.clone());
                interfaces.push(cfg);
            }
            Err(e) => {
                tracing::warn!(regex = %iface_cfg.regex, error = %e, "Invalid multicast interface regex");
            }
        }
    }

    if interfaces.is_empty() {
        tracing::info!("No multicast interfaces configured");
        return None;
    }

    let mc_config = MulticastConfig::new(interfaces);
    let (multicast, mut peer_rx) = Multicast::new(*core.public_key(), mc_config);

    let multicast = Arc::new(multicast);

    // Set the listener factory so multicast can create TLS listeners on-demand
    if let Some(links) = links {
        let factory = LinksListenerFactory::new(Arc::clone(links));
        multicast.set_listener_factory(Arc::new(factory));
    }

    // Start the multicast module
    if let Err(e) = multicast.clone().start().await {
        tracing::warn!(error = %e, "Failed to start multicast module");
        return None;
    }

    tracing::info!("Multicast module started");

    // Spawn a task to handle discovered peers
    let links_clone = links.cloned();
    tokio::spawn(async move {
        while let Some(event) = peer_rx.recv().await {
            // Connect to the discovered peer
            if let Some(ref links) = links_clone {
                if links.has_active_connection(&event.public_key) {
                    tracing::trace!(
                        peer = %hex::encode(&event.public_key.as_bytes()[..8]),
                        addr = %event.addr,
                        "Skipping multicast connect, link already active"
                    );
                    continue;
                }

                let links = Arc::clone(links);
                let addr = event.addr;
                let password = event.password.into_bytes();
                let priority = event.priority;

                tokio::spawn(async move {
                    match links
                        .connect(
                            addr,
                            "", // No source interface constraint
                            LinkType::Ephemeral,
                            priority,
                            &password,
                        )
                        .await
                    {
                        Ok(remote_key) => {
                            tracing::debug!(
                                peer = %hex::encode(&remote_key.as_bytes()[..8]),
                                addr = %addr,
                                "Connected to multicast peer"
                            );
                        }
                        Err(e) => {
                            tracing::debug!(
                                addr = %addr,
                                error = %e,
                                "Failed to connect to multicast peer"
                            );
                        }
                    }
                });
            }
        }
    });

    Some(multicast)
}
