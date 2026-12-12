//! Configure the optional TUN device and bridge it to packet routing.
use crate::routing::RoutingRuntime;
use std::sync::Arc;
use tokio::sync::mpsc;
use yggdrasil::{AdminServer, Core, NodeConfig};
use yggdrasil_tun::{TunAdapter, TunConfig};

pub(super) async fn start(
    config: &NodeConfig,
    core: &Arc<Core>,
    routing: Arc<RoutingRuntime>,
    admin_server: Option<&Arc<AdminServer>>,
    incoming_rx: Option<mpsc::UnboundedReceiver<Vec<u8>>>,
) -> Option<Arc<TunAdapter>> {
    let if_name = if config.if_name.is_empty() {
        "auto".to_string()
    } else {
        config.if_name.clone()
    };

    // Check if TUN is disabled
    if if_name == "none" || if_name == "dummy" {
        tracing::info!("TUN adapter disabled");
        if let Some(admin) = admin_server {
            admin.set_tun_info(None, None, false);
        }
        return None;
    }

    let if_mtu = if config.if_mtu == 0 {
        65535
    } else {
        config.if_mtu as u16
    };

    let tun_config = TunConfig {
        name: if_name.clone(),
        mtu: if_mtu,
    };

    let tun = Arc::new(TunAdapter::new(
        core.address().clone(),
        core.subnet().clone(),
        tun_config,
    ));

    match tun.start().await {
        Ok(()) => {
            tracing::info!(name = if_name, mtu = if_mtu, "TUN adapter started");
            routing.set_session_mtu(if_mtu as u32);

            // Update admin server with TUN info
            if let Some(admin) = admin_server {
                admin.set_tun_info(Some(if_name), Some(if_mtu as u64), true);
            }

            // Spawn TUN read loop (outgoing packets)
            let tun_clone = Arc::clone(&tun);
            let routing_clone = incoming_rx.as_ref().map(|_| routing);
            tokio::spawn(async move {
                tun_read_loop(tun_clone, routing_clone).await;
            });

            // Spawn TUN write loop (incoming packets from peers)
            if let Some(rx) = incoming_rx {
                let tun_clone = Arc::clone(&tun);
                tokio::spawn(async move {
                    tun_write_loop(tun_clone, rx).await;
                });
            }

            Some(tun)
        }
        Err(e) => {
            tracing::error!(error = %e, "Failed to start TUN adapter");
            if let Some(admin) = admin_server {
                admin.set_tun_info(None, None, false);
            }
            // Don't fail the daemon if TUN fails, just log the error
            None
        }
    }
}

async fn tun_read_loop(tun: Arc<TunAdapter>, routing: Option<Arc<RoutingRuntime>>) {
    let mut buf = vec![0u8; 65535];
    loop {
        match tun.recv(&mut buf).await {
            Ok(n) => {
                if n == 0 {
                    continue;
                }
                let packet = &buf[..n];

                // Check if it's an IPv6 packet
                if packet.is_empty() || (packet[0] >> 4) != 6 {
                    tracing::trace!(
                        len = n,
                        first_byte = packet.get(0).copied().unwrap_or(0),
                        "Skipped non-IPv6 packet"
                    );
                    continue; // Not IPv6
                }

                if packet.len() < 40 {
                    tracing::trace!(len = n, "Skipped too-short IPv6 packet");
                    continue; // Too short for IPv6 header
                }

                // Parse IPv6 header to extract source and destination
                let src_addr: std::net::Ipv6Addr = {
                    let bytes: [u8; 16] = packet[8..24]
                        .try_into()
                        .expect("IPv6 source address slice is exactly 16 bytes");
                    bytes.into()
                };
                let dst_addr: std::net::Ipv6Addr = {
                    let bytes: [u8; 16] = packet[24..40]
                        .try_into()
                        .expect("IPv6 destination address slice is exactly 16 bytes");
                    bytes.into()
                };
                let next_header = packet[6];
                let hop_limit = packet[7];

                tracing::trace!(
                    len = n,
                    src = %src_addr,
                    dst = %dst_addr,
                    next_header = next_header,
                    hop_limit = hop_limit,
                    "Received IPv6 packet from TUN"
                );

                if let Some(ref routing) = routing {
                    if let Some(ptb) = routing.handle_outgoing_ipv6_packet(packet) {
                        if let Err(e) = tun.send(&ptb).await {
                            tracing::debug!(error = %e, "Failed to write ICMPv6 Packet Too Big to TUN");
                        }
                    }
                } else {
                    tracing::trace!("Links not available, cannot route packet");
                }
            }
            Err(e) => {
                tracing::debug!(error = %e, "TUN read error");
                // If the TUN device is closed, exit the loop
                if !tun.is_running().await {
                    break;
                }
            }
        }
    }
}

async fn tun_write_loop(tun: Arc<TunAdapter>, mut rx: mpsc::UnboundedReceiver<Vec<u8>>) {
    while let Some(packet) = rx.recv().await {
        // Validate it's an IPv6 packet
        if packet.is_empty() || (packet[0] >> 4) != 6 {
            tracing::trace!(
                len = packet.len(),
                first_byte = packet.get(0).copied().unwrap_or(0),
                "Skipped non-IPv6 incoming packet"
            );
            continue;
        }

        if packet.len() < 40 {
            tracing::trace!(len = packet.len(), "Skipped too-short incoming IPv6 packet");
            continue;
        }

        // Parse IPv6 header for logging
        let src_addr: std::net::Ipv6Addr = {
            let bytes: [u8; 16] = packet[8..24]
                .try_into()
                .expect("IPv6 source address slice is exactly 16 bytes");
            bytes.into()
        };
        let dst_addr: std::net::Ipv6Addr = {
            let bytes: [u8; 16] = packet[24..40]
                .try_into()
                .expect("IPv6 destination address slice is exactly 16 bytes");
            bytes.into()
        };

        tracing::debug!(
            len = packet.len(),
            src = %src_addr,
            dst = %dst_addr,
            "Writing incoming packet to TUN"
        );

        // Write to TUN
        if let Err(e) = tun.send(&packet).await {
            tracing::debug!(error = %e, "Failed to write packet to TUN");
            // If TUN is closed, exit the loop
            if !tun.is_running().await {
                break;
            }
        }
    }
    tracing::debug!("TUN write loop exited");
}
