//! Configure peer connections and route authenticated stream events.
use crate::routing::RoutingRuntime;
use std::{sync::Arc, time::Duration};
use tokio::sync::mpsc;
use yggdrasil::NodeConfig;
use yggdrasil_link::{Links, link::endpoint_for_log};

/// Start the links manager for peer connections.
pub(super) async fn start(
    config: &NodeConfig,
    routing: Arc<RoutingRuntime>,
    allowed_keys: Vec<yggdrasil_types::PublicKey>,
) -> Option<(Arc<Links>, mpsc::UnboundedReceiver<Vec<u8>>)> {
    let private_key = routing.core().private_key().clone();
    let (links, mut event_rx) = Links::new(private_key);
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

    let routing_for_peers = Arc::clone(&routing);
    let links_for_events = Arc::clone(&links);

    let routing_for_nodeinfo = Arc::clone(&routing);
    routing
        .core()
        .set_session_send(Arc::new(move |key, payload| {
            routing_for_nodeinfo.send_session_payload(key, payload);
        }));

    // Periodic routing maintenance
    let routing_for_tick = Arc::clone(&routing);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        loop {
            interval.tick().await;
            routing_for_tick.maintenance_tick().await;
        }
    });

    // Create channel for incoming decrypted packets to be written to TUN
    let (incoming_tx, incoming_rx) = mpsc::unbounded_channel::<Vec<u8>>();

    // Clone routing for the peer event handler
    let routing_clone = Arc::clone(&routing_for_peers);

    // Spawn a task to handle peer connection events
    tokio::spawn(async move {
        while let Some(event) = event_rx.recv().await {
            let dir = if event.outbound {
                "outbound"
            } else {
                "inbound"
            };
            tracing::info!(
                peer = %hex::encode(&event.public_key.as_bytes()[..8]),
                addr = %event.ipv6_addr,
                remote = %event.remote_addr,
                local = %event.local_addr,
                direction = dir,
                peer_port = event.peer_port,
                "Peer connected"
            );

            // Inform routing about the new peer so announcements and requests can be sent
            routing_for_peers
                .register_peer(
                    event.public_key,
                    event.peer_port,
                    event.priority,
                    event.outgoing_tx,
                )
                .await;

            // Spawn a task to handle events from this peer
            let key = event.public_key;
            let port = event.peer_port;
            let routing_for_peer = Arc::clone(&routing_clone);
            let incoming_tx_for_peer = incoming_tx.clone();
            let links_for_peer = Arc::clone(&links_for_events);
            let mut peer_event_rx = event.event_rx;
            tokio::spawn(async move {
                let mut disconnect_error = None;
                while let Some(peer_event) = peer_event_rx.recv().await {
                    if !routing_for_peer.is_current(&key, port) {
                        break;
                    }
                    match peer_event {
                        yggdrasil_link::PeerEvent::SigRequest { from, req } => {
                            tracing::trace!(
                                from = %hex::encode(&from.as_bytes()[..8]),
                                seq = req.seq,
                                nonce = req.nonce,
                                "Received signature request"
                            );
                        }
                        yggdrasil_link::PeerEvent::SigResponse { from, res, rtt } => {
                            tracing::debug!(
                                from = %hex::encode(&from.as_bytes()[..8]),
                                seq = res.req.seq,
                                port = res.port,
                                rtt_ms = rtt.as_millis(),
                                "Received signature response"
                            );
                            routing_for_peer
                                .handle_sig_response(from, port, res, rtt)
                                .await;
                        }
                        yggdrasil_link::PeerEvent::Announce { from, announce } => {
                            tracing::debug!(
                                from = %hex::encode(&from.as_bytes()[..8]),
                                key = %hex::encode(&announce.key.as_bytes()[..8]),
                                parent = %hex::encode(&announce.parent.as_bytes()[..8]),
                                port = announce.sig_res.port,
                                "Received router announcement"
                            );
                            routing_for_peer.handle_announce(from, port, announce).await;
                        }
                        yggdrasil_link::PeerEvent::Traffic { from, traffic } => {
                            tracing::trace!(
                                from = %hex::encode(&from.as_bytes()[..8]),
                                source = %hex::encode(&traffic.source.as_bytes()[..8]),
                                dest = %hex::encode(&traffic.dest.as_bytes()[..8]),
                                payload_len = traffic.payload.len(),
                                "Received traffic"
                            );
                            routing_for_peer.handle_incoming_traffic(
                                from,
                                traffic,
                                &incoming_tx_for_peer,
                            );
                        }
                        yggdrasil_link::PeerEvent::BloomFilter { from, data } => {
                            tracing::trace!(
                                from = %hex::encode(&from.as_bytes()[..8]),
                                data_len = data.len(),
                                "Received bloom filter update"
                            );
                            routing_for_peer
                                .handle_inbound_bloom(from, port, data)
                                .await;
                        }
                        yggdrasil_link::PeerEvent::PathLookup { from, lookup } => {
                            tracing::trace!(
                                from = %hex::encode(&from.as_bytes()[..8]),
                                source = %hex::encode(&lookup.source.as_bytes()[..8]),
                                dest = %hex::encode(&lookup.dest.as_bytes()[..8]),
                                "Received path lookup"
                            );
                            routing_for_peer.handle_path_lookup(from, lookup);
                        }
                        yggdrasil_link::PeerEvent::PathNotify { from, notify } => {
                            tracing::trace!(
                                from = %hex::encode(&from.as_bytes()[..8]),
                                source = %hex::encode(&notify.source.as_bytes()[..8]),
                                dest = %hex::encode(&notify.dest.as_bytes()[..8]),
                                "Received path notify"
                            );
                            routing_for_peer.forward_path_notify(notify);
                        }
                        yggdrasil_link::PeerEvent::PathBroken { from, broken } => {
                            tracing::trace!(
                                from = %hex::encode(&from.as_bytes()[..8]),
                                source = %hex::encode(&broken.source.as_bytes()[..8]),
                                dest = %hex::encode(&broken.dest.as_bytes()[..8]),
                                "Received path broken"
                            );
                            routing_for_peer.forward_path_broken(broken);
                        }
                        yggdrasil_link::PeerEvent::Disconnected { error, .. } => {
                            disconnect_error = error;
                            break;
                        }
                    }
                }
                // Aborting a peer handler also closes the channel without an
                // explicit Disconnected event. Retire only this stream.
                tracing::info!(
                    peer = %hex::encode(&key.as_bytes()[..8]),
                    error = ?disconnect_error, "Peer disconnected"
                );
                links_for_peer.cleanup_connection(&key, port, disconnect_error);
                routing_for_peer.peer_disconnected(&key, port).await;
            });
        }
    });

    Some((links, incoming_rx))
}
