//! Configure peer connections and route authenticated stream events.
use crate::routing::RoutingRuntime;
use std::{
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use yggdrasil::NodeConfig;
use yggdrasil_link::{Links, PeerConnectedEvent, PeerEvent, link::endpoint_for_log};
use yggdrasil_types::{PeerPort, PublicKey};

/// Start the links manager for peer connections.
pub(super) async fn start(
    tasks: &mut JoinSet<()>,
    config: &NodeConfig,
    routing: Arc<RoutingRuntime>,
    allowed_keys: Vec<PublicKey>,
) -> Option<(Arc<Links>, mpsc::UnboundedReceiver<Vec<u8>>)> {
    let private_key = routing.core().private_key().clone();
    let (links, event_rx) = Links::new(private_key);
    let links = Arc::new(links);

    // Start the links manager
    if let Err(e) = links.start().await {
        tracing::warn!(error = %e, "Failed to start links manager");
        return None;
    }

    links.set_allowed_keys(allowed_keys);

    tracing::info!("Links manager started");

    for uri in &config.listen {
        match links.listen_uri(uri).await {
            Ok(port) => {
                tracing::info!(uri = %endpoint_for_log(uri), port, "Listener started");
            }
            Err(e) => {
                tracing::warn!(uri = %endpoint_for_log(uri), error = %e, "Failed to start listener");
            }
        }
    }

    for uri in &config.peers {
        links.spawn_persistent_peer(uri.clone(), String::new());
    }

    for (sintf, peers) in &config.interface_peers {
        for uri in peers {
            links.spawn_persistent_peer(uri.clone(), sintf.clone());
        }
    }

    let for_session = Arc::downgrade(&routing);
    routing
        .core()
        .set_session_send(Arc::new(move |key, payload| {
            if let Some(routing) = for_session.upgrade() {
                routing.send_session_payload(key, payload);
            }
        }));
    let maintenance = Arc::clone(&routing);
    tasks.spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        loop {
            interval.tick().await;
            maintenance.core().sessions().cleanup_pending();
            maintenance.maintenance_tick().await;
        }
    });

    let (incoming_tx, incoming_rx) = mpsc::unbounded_channel();
    tasks.spawn(accept_peers(
        event_rx,
        Arc::downgrade(&links),
        routing,
        incoming_tx,
    ));
    Some((links, incoming_rx))
}

async fn accept_peers(
    mut events: mpsc::UnboundedReceiver<PeerConnectedEvent>,
    links: Weak<Links>,
    routing: Arc<RoutingRuntime>,
    incoming: mpsc::UnboundedSender<Vec<u8>>,
) {
    let mut peers = JoinSet::new();
    loop {
        let event = tokio::select! {
            event = events.recv() => match event {
                Some(event) => event,
                None => return,
            },
            _ = peers.join_next(), if !peers.is_empty() => continue,
        };
        let key = event.public_key;
        let port = event.peer_port;
        tracing::info!(
            peer = %hex::encode(&key.as_bytes()[..8]),
            addr = %event.ipv6_addr,
            remote = %event.remote_addr,
            local = %event.local_addr,
            direction = if event.outbound { "outbound" } else { "inbound" },
            peer_port = port,
            "Peer connected"
        );

        // Register in admission order so a late task cannot replace a newer stream.
        routing
            .register_peer(key, port, event.priority, event.outgoing_tx)
            .await;
        peers.spawn(serve_peer(
            key,
            port,
            event.event_rx,
            links.clone(),
            Arc::clone(&routing),
            incoming.clone(),
        ));
    }
}

async fn serve_peer(
    key: PublicKey,
    port: PeerPort,
    mut events: mpsc::UnboundedReceiver<PeerEvent>,
    links: Weak<Links>,
    routing: Arc<RoutingRuntime>,
    incoming: mpsc::UnboundedSender<Vec<u8>>,
) {
    let mut disconnect_error = None;
    while let Some(event) = events.recv().await {
        if !routing.is_current(&key, port) {
            break;
        }
        match event {
            // The link layer already signs and sends the reply.
            PeerEvent::SigRequest { .. } => {}
            PeerEvent::SigResponse { from, res, rtt } => {
                routing.handle_sig_response(from, port, res, rtt).await
            }
            PeerEvent::Announce { from, announce } => {
                routing.handle_announce(from, port, announce).await
            }
            PeerEvent::Traffic { from, traffic } => {
                routing.handle_incoming_traffic(from, traffic, &incoming)
            }
            PeerEvent::BloomFilter { from, data } => {
                routing.handle_inbound_bloom(from, port, data).await
            }
            PeerEvent::PathLookup { from, lookup } => routing.handle_path_lookup(from, lookup),
            PeerEvent::PathNotify { notify, .. } => routing.forward_path_notify(notify),
            PeerEvent::PathBroken { broken, .. } => routing.forward_path_broken(broken),
            PeerEvent::Disconnected { error, .. } => {
                disconnect_error = error;
                break;
            }
        }
    }
    // Aborting a peer handler also closes the channel without an explicit
    // Disconnected event. Retire only this stream.
    tracing::info!(peer = %hex::encode(&key.as_bytes()[..8]), error = ?disconnect_error, "Peer disconnected");
    if let Some(links) = links.upgrade() {
        links.cleanup_connection(&key, port, disconnect_error);
    }
    routing.peer_disconnected(&key, port).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use yggdrasil::Core;
    use yggdrasil_types::PrivateKey;

    #[tokio::test]
    async fn closed_event_stream_retires_its_port_without_a_disconnect_message() {
        let core = Arc::new(Core::with_private_key(PrivateKey::generate()).unwrap());
        let routing = Arc::new(RoutingRuntime::new(core));
        let key = PrivateKey::generate().public_key();
        let (outgoing, _rx) = mpsc::channel(16);
        routing.register_peer(key, 3, 0, outgoing).await;
        let (tx, events) = mpsc::unbounded_channel();
        let (tun, _packets) = mpsc::unbounded_channel();
        drop(tx);
        serve_peer(key, 3, events, Weak::new(), Arc::clone(&routing), tun).await;
        assert!(!routing.is_current(&key, 3));
        assert!(routing.router().read().pending_requests().is_empty());
    }
}
