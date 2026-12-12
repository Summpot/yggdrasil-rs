//! Configure the optional TUN device and bridge it to packet routing.
use crate::routing::RoutingRuntime;
use std::sync::Arc;
use tokio::{sync::mpsc, task::JoinSet};
use yggdrasil::{AdminServer, Core, Ipv6Packet, NodeConfig, icmpv6};
use yggdrasil_tun::{TunAdapter, TunConfig};

fn settings(config: &NodeConfig) -> Option<TunConfig> {
    if matches!(config.if_name.as_str(), "none" | "dummy") {
        return None;
    }
    let mut tun = TunConfig::default();
    if !config.if_name.is_empty() {
        tun.name.clone_from(&config.if_name);
    }
    if config.if_mtu != 0 {
        // Preserve the original narrowing of the public u64 field.
        tun.mtu = config.if_mtu as u16;
    }
    Some(tun)
}

pub(super) async fn start(
    tasks: &mut JoinSet<()>,
    config: &NodeConfig,
    core: &Arc<Core>,
    routing: Arc<RoutingRuntime>,
    admin: Option<&Arc<AdminServer>>,
    incoming: Option<mpsc::UnboundedReceiver<Vec<u8>>>,
) -> Option<Arc<TunAdapter>> {
    let tun = if let Some(settings) = settings(config) {
        let tun = Arc::new(TunAdapter::new(*core.address(), *core.subnet(), settings));
        match tun.start().await {
            Ok(()) => Some(tun),
            Err(error) => {
                tracing::error!(%error, "Failed to start TUN adapter");
                None
            }
        }
    } else {
        tracing::info!("TUN adapter disabled");
        None
    };
    if let Some(admin) = admin {
        match &tun {
            Some(tun) => admin.set_tun_info(
                Some(tun.config().name.clone()),
                Some(tun.config().mtu.into()),
                true,
            ),
            None => admin.set_tun_info(None, None, false),
        }
    }
    let tun = tun?;
    let reader_routing = incoming.as_ref().map(|_| routing);
    tasks.spawn(tun_read_loop(Arc::clone(&tun), reader_routing));
    if let Some(rx) = incoming {
        tasks.spawn(tun_write_loop(Arc::clone(&tun), rx));
    }
    Some(tun)
}

fn handle_outgoing(routing: &RoutingRuntime, raw: &[u8], mtu: u16) -> Option<Vec<u8>> {
    let packet = Ipv6Packet::parse(raw)?;
    tracing::trace!(
        len = raw.len(), src = %packet.source(), dst = %packet.destination(),
        next_header = packet.next_header(), hop_limit = packet.hop_limit(),
        "Received IPv6 packet from TUN"
    );

    // Match the existing ipv6rwc behavior. The MTU check precedes the
    // destination range check, and the ICMPv6 reply advertises at least 1280.
    if let Some(reply) = icmpv6::maybe_packet_too_big(raw, u32::from(mtu).max(1280)) {
        return Some(reply);
    }
    routing.send_ipv6(packet);
    None
}

async fn tun_read_loop(tun: Arc<TunAdapter>, routing: Option<Arc<RoutingRuntime>>) {
    let mut buf = vec![0u8; usize::from(u16::MAX)];
    let mtu = tun.config().mtu;
    loop {
        match tun.recv(&mut buf).await {
            Ok(n) => {
                let Some(routing) = &routing else { continue };
                if let Some(reply) = handle_outgoing(routing, &buf[..n], mtu) {
                    if let Err(error) = tun.send(&reply).await {
                        tracing::debug!(%error, "Failed to write ICMPv6 Packet Too Big to TUN");
                    }
                }
            }
            Err(error) => {
                tracing::debug!(%error, "TUN read error");
                if !tun.is_running().await {
                    break;
                }
            }
        }
    }
}

async fn tun_write_loop(tun: Arc<TunAdapter>, mut rx: mpsc::UnboundedReceiver<Vec<u8>>) {
    while let Some(raw) = rx.recv().await {
        let Some(packet) = Ipv6Packet::parse(&raw) else {
            continue;
        };
        tracing::debug!(len=raw.len(), src=%packet.source(), dst=%packet.destination(), "Writing incoming packet to TUN");
        if let Err(error) = tun.send(packet.as_bytes()).await {
            tracing::debug!(%error, "Failed to write packet to TUN");
            if !tun.is_running().await {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use yggdrasil_types::PrivateKey;

    fn sample_ipv6(len: usize) -> Vec<u8> {
        let mut p = vec![0u8; len];
        p[0] = 0x60;
        let payload = (len.saturating_sub(40) as u16).to_be_bytes();
        p[4..6].copy_from_slice(&payload);
        p[7] = 64;
        p[24] = 0x02;
        p[39] = 1;
        p
    }

    #[test]
    fn oversized_tun_packet_produces_icmpv6_type_2() {
        let core = Arc::new(Core::with_private_key(PrivateKey::generate()).unwrap());
        let routing = RoutingRuntime::new(core);
        let packet = sample_ipv6(2000);
        let ptb = handle_outgoing(&routing, &packet, 1280).expect("packet too big");
        assert_eq!(ptb[0] >> 4, 6);
        assert_eq!(ptb[6], 58);
        assert_eq!(ptb[40], 2);
        assert_eq!(&ptb[44..48], &1280u32.to_be_bytes());
        assert!(handle_outgoing(&routing, &sample_ipv6(40), 1280).is_none());
    }

    #[test]
    fn truncated_ipv6_cannot_reach_address_lookup() {
        let core = Arc::new(Core::with_private_key(PrivateKey::generate()).unwrap());
        let routing = RoutingRuntime::new(core);
        for size in 0..40 {
            assert!(handle_outgoing(&routing, &vec![0x60; size], 1280).is_none());
        }
    }

    #[test]
    fn mtu_floor_and_range_check_order_are_stable() {
        let routing = RoutingRuntime::new(Arc::new(
            Core::with_private_key(PrivateKey::generate()).unwrap(),
        ));
        let mut packet = sample_ipv6(1281);
        packet[0] = 0x6d;
        packet[24] = 0x20; // outside the overlay
        let reply = handle_outgoing(&routing, &packet, 900).unwrap();
        assert_eq!(&reply[44..48], &1280u32.to_be_bytes());
        assert_eq!(&reply[48..], &packet[..512]);
        assert!(handle_outgoing(&routing, &packet[..1280], 900).is_none());
        packet[0] = 0x40;
        assert!(handle_outgoing(&routing, &packet, 900).is_none());
    }

    #[test]
    fn disabled_and_default_device_settings_preserve_config_semantics() {
        let mut config = NodeConfig::generate();
        for disabled in ["none", "dummy"] {
            config.if_name = disabled.to_owned();
            assert!(settings(&config).is_none());
        }
        config.if_name.clear();
        config.if_mtu = 0;
        let default = settings(&config).unwrap();
        assert_eq!(default.name, "auto");
        assert_eq!(default.mtu, 65535);
        config.if_name = "overlay".to_string();
        for mtu in [900, 1280, 65535, 65536, 65537] {
            config.if_mtu = mtu;
            let settings = settings(&config).unwrap();
            assert_eq!(settings.name, "overlay");
            assert_eq!(settings.mtu, mtu as u16);
        }
    }
}
