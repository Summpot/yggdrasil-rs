//! Map discovery configuration and dial the peers it finds.
use std::sync::Arc;
use tokio::task::JoinSet;
use yggdrasil::{Core, NodeConfig};
use yggdrasil_link::{LinkType, Links, LinksListenerFactory};
use yggdrasil_multicast::{
    Multicast, MulticastConfig, MulticastInterfaceConfig as MulticastIfaceConfig,
    PeerDiscoveredEvent,
};

pub(super) async fn start(
    tasks: &mut JoinSet<()>,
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

    if let Some(links) = links {
        let links = Arc::downgrade(links);
        tasks.spawn(async move {
            let mut dials = JoinSet::new();
            loop {
                let event = tokio::select! {
                    event = peer_rx.recv() => match event {
                        Some(event) => event,
                        None => return,
                    },
                    _ = dials.join_next(), if !dials.is_empty() => continue,
                };
                let Some(manager) = links.upgrade() else {
                    return;
                };
                if !manager.has_active_connection(&event.public_key) {
                    dials.spawn(dial(manager, event));
                }
            }
        });
    }
    Some(multicast)
}

async fn dial(links: Arc<Links>, event: PeerDiscoveredEvent) {
    let addr = event.addr;
    match links
        .connect(
            addr,
            "",
            LinkType::Ephemeral,
            event.priority,
            event.password.as_bytes(),
        )
        .await
    {
        Ok(remote_key) => {
            tracing::debug!(peer = %hex::encode(&remote_key.as_bytes()[..8]), %addr, "Connected to multicast peer")
        }
        Err(error) => tracing::debug!(%addr, %error, "Failed to connect to multicast peer"),
    }
}
