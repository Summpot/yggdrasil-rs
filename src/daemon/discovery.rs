//! Map discovery configuration and dial the peers it finds.
use std::sync::Arc;
use tokio::task::JoinSet;
use yggdrasil::{Core, NodeConfig};
use yggdrasil_link::{Links, LinksListenerFactory};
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
    match links.connect_discovered(&event).await {
        Ok(remote_key) => {
            tracing::debug!(peer = %hex::encode(&remote_key.as_bytes()[..8]), %addr, "Connected to multicast peer")
        }
        Err(error) => tracing::debug!(%addr, %error, "Failed to connect to multicast peer"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::timeout;
    use yggdrasil_types::PrivateKey;

    #[tokio::test]
    async fn discovery_only_publishes_the_advertised_identity() {
        let (server, _incoming) = Links::new(PrivateKey::generate());
        let server = Arc::new(server);
        server.start().await.unwrap();
        let mut addr = "127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap();
        addr.set_port(server.listen(addr, "", b"local").await.unwrap());

        for matches in [false, true] {
            let (client, mut events) = Links::new(PrivateKey::generate());
            let client = Arc::new(client);
            client.start().await.unwrap();
            let event = PeerDiscoveredEvent {
                public_key: if matches {
                    *server.public_key()
                } else {
                    PrivateKey::generate().public_key()
                },
                addr,
                interface: "test".into(),
                priority: 3,
                password: "local".into(),
            };
            timeout(Duration::from_secs(5), dial(Arc::clone(&client), event))
                .await
                .unwrap();
            if matches {
                let peer = events.try_recv().unwrap();
                assert_eq!(peer.public_key, *server.public_key());
                assert_eq!(peer.priority, 3);
                assert_eq!(client.get_links()[0].info.uri, format!("tls://{addr}"));
            } else {
                assert!(events.try_recv().is_err());
                assert!(client.get_links().is_empty());
            }
            client.stop();
        }
        server.stop();
    }
}
