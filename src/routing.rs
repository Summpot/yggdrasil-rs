use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dashmap::DashMap;
use hex;
use parking_lot::RwLock;
use tokio::sync::mpsc::{self, error::TrySendError};
use tracing::{debug, trace, warn};
use yggdrasil_link::OutgoingPacket;
use yggdrasil_routing::{Router, RouterCallbacks, RouterConfig, RoutingBloom, WireBloom};
use yggdrasil_session::{HandleResult, WriteResult};
use yggdrasil_types::{PeerPort, PublicKey, WireError};
use yggdrasil_wire::{
    PathBroken, PathLookup, PathNotify, PathNotifyInfo, Traffic, WireDecode, WireEncode,
    WirePacketType,
};

use yggdrasil::icmpv6;
use yggdrasil::proto::{classify_decrypted_payload, wrap_session_traffic, DecryptedPayload};
use yggdrasil::Core;

/// Registry for tracking peer outgoing channels.
pub type PeerRegistry = Arc<DashMap<PublicKey, mpsc::Sender<OutgoingPacket>>>;

#[derive(Default)]
struct RouterActions {
    sig_requests: Vec<(PublicKey, yggdrasil_wire::RouterSigReq)>,
    announcements: Vec<(PublicKey, yggdrasil_wire::RouterAnnounce)>,
    blooms: Vec<(PublicKey, Vec<u8>)>,
}

/// Router callbacks used by the main crate to configure bloom transforms.
struct RoutingCallbacks;

impl RouterCallbacks for RoutingCallbacks {
    fn bloom_transform(&self, key: &PublicKey) -> PublicKey {
        // Match the Go implementation by using the /64 subnet-derived key so
        // that lookups can operate on partial keys reconstructed from
        // addresses.
        yggdrasil_address::subnet_for_key(key)
            .map(|s| s.get_key())
            .unwrap_or(*key)
    }

    fn path_notify(&self, _key: &PublicKey) {}
}

/// Routing runtime that drives the router state machine and packet forwarding.
pub struct RoutingRuntime {
    core: Arc<Core>,
    router: Arc<RwLock<Router>>,
    last_sig_requests: RwLock<HashMap<PublicKey, (u64, u64)>>,
    peer_ports: RwLock<HashMap<PublicKey, PeerPort>>, // track latest port per peer
    /// Session/TUN MTU used for ICMPv6 Packet Too Big (Go `ipv6rwc` MTU).
    session_mtu: AtomicU32,
}

impl RoutingRuntime {
    pub fn new(core: Arc<Core>) -> Self {
        let callbacks = Arc::new(RoutingCallbacks);
        let mut router = Router::new(
            core.private_key().clone(),
            RouterConfig::default(),
            callbacks,
        );
        // Start as root so we always have our own routing info
        let _ = router.become_root();

        Self {
            core,
            router: Arc::new(RwLock::new(router)),
            last_sig_requests: RwLock::new(HashMap::new()),
            peer_ports: RwLock::new(HashMap::new()),
            session_mtu: AtomicU32::new(65535),
        }
    }

    /// Session payload MTU advertised in ICMPv6 Packet Too Big.
    pub fn set_session_mtu(&self, mtu: u32) {
        self.session_mtu.store(mtu.max(1280), Ordering::Relaxed);
    }

    pub fn session_mtu(&self) -> u32 {
        self.session_mtu.load(Ordering::Relaxed)
    }

    pub fn core(&self) -> &Arc<Core> {
        &self.core
    }

    /// Encrypt and send an already-typed session payload (traffic or proto).
    pub fn send_session_payload(&self, dest: PublicKey, payload: Vec<u8>, registry: &PeerRegistry) {
        let sessions = self.core.sessions();
        match sessions.write_to(dest, payload) {
            WriteResult::Send { data } => self.send_encrypted_payload(dest, data, registry),
            WriteResult::NeedInit { dest: _, init } => {
                match sessions.encrypt_init(&dest, &init) {
                    Ok(init_data) => self.send_encrypted_payload(dest, init_data, registry),
                    Err(e) => warn!(
                        dest = %hex::encode(&dest.as_bytes()[..8]),
                        error = %e,
                        "Failed to encrypt session init"
                    ),
                }
            }
        }
    }

    /// Register a new peer with the routing subsystem and dispatch initial control traffic.
    pub fn register_peer(
        &self,
        key: PublicKey,
        port: PeerPort,
        priority: u8,
        registry: &PeerRegistry,
    ) {
        {
            let mut ports = self.peer_ports.write();
            ports.insert(key, port);
        }

        let actions = {
            let mut router = self.router.write();
            router.add_peer_with_port(key, port, priority);
            router.do_maintenance();
            self.collect_actions_locked(&mut router)
        };

        self.dispatch(actions, registry);
    }

    /// Handle a peer disconnection.
    pub fn peer_disconnected(&self, key: &PublicKey, registry: &PeerRegistry) {
        let port_opt = { self.peer_ports.write().remove(key) };
        if let Some(port) = port_opt {
            let actions = {
                let mut router = self.router.write();
                router.remove_peer(key, port);
                router.do_maintenance();
                self.collect_actions_locked(&mut router)
            };
            self.dispatch(actions, registry);
        }
    }

    /// Handle a signature response from a peer.
    pub fn handle_sig_response(
        &self,
        from: PublicKey,
        res: yggdrasil_wire::RouterSigRes,
        rtt: Duration,
        registry: &PeerRegistry,
    ) {
        let actions = {
            let mut router = self.router.write();
            router.handle_sig_response(&from, &res, rtt);
            router.do_maintenance();
            self.collect_actions_locked(&mut router)
        };
        self.dispatch(actions, registry);
    }

    /// Handle an incoming router announcement.
    pub fn handle_announce(
        &self,
        from: PublicKey,
        ann: yggdrasil_wire::RouterAnnounce,
        registry: &PeerRegistry,
    ) {
        let actions = {
            let mut router = self.router.write();
            let changed = router.handle_announce(&from, &ann);
            if changed {
                router.do_maintenance();
            }
            self.collect_actions_locked(&mut router)
        };
        self.dispatch(actions, registry);
    }

    /// Periodic router maintenance tick.
    pub fn maintenance_tick(&self, registry: &PeerRegistry) {
        let actions = {
            let mut router = self.router.write();
            router.do_maintenance();
            self.collect_actions_locked(&mut router)
        };
        self.dispatch(actions, registry);
    }

    /// Handle IPv6 packet read from TUN.
    ///
    /// Returns an ICMPv6 Packet Too Big to write back to TUN when the packet
    /// exceeds the session MTU.
    pub fn handle_outgoing_ipv6_packet(
        &self,
        packet: &[u8],
        registry: &PeerRegistry,
    ) -> Option<Vec<u8>> {
        if let Some(ptb) = icmpv6::maybe_packet_too_big(packet, self.session_mtu()) {
            return Some(ptb);
        }

        let dst_bytes: [u8; 16] = packet[24..40]
            .try_into()
            .expect("IPv6 destination address slice is exactly 16 bytes");
        let dest_addr: std::net::Ipv6Addr = dst_bytes.into();

        // Only handle Yggdrasil range
        if dst_bytes[0] != 0x02 && dst_bytes[0] != 0x03 {
            trace!(dst = %dest_addr, "Destination not in Yggdrasil range, ignoring");
            return None;
        }

        let dest_ygg_addr = yggdrasil_address::Address::from_bytes(dst_bytes);
        let dest_key = {
            let router = self.router.read();
            router.key_for_address(&dest_ygg_addr)
        };

        let dest_key = match dest_key {
            Some(key) => key,
            None => {
                // Attempt a key lookup using the partial key derived from the
                // destination address. This mirrors the Go implementation's
                // SendLookup path when we don't yet know the full public key.
                let partial = dest_ygg_addr.get_key();
                warn!(dst = %dest_addr, "No known public key for destination address, initiating lookup");
                self.initiate_path_lookup(partial, None, registry);
                return None;
            }
        };

        self.send_session_payload(dest_key, wrap_session_traffic(packet), registry);
        None
    }

    /// Handle a Traffic packet received from a peer.
    pub fn handle_incoming_traffic(
        &self,
        from: PublicKey,
        traffic: Traffic,
        registry: &PeerRegistry,
        incoming_tx: &mpsc::UnboundedSender<Vec<u8>>,
    ) {
        debug!(
            from = %hex::encode(&from.as_bytes()[..8]),
            source = %hex::encode(&traffic.source.as_bytes()[..8]),
            dest = %hex::encode(&traffic.dest.as_bytes()[..8]),
            our_key = %hex::encode(&self.core.public_key().as_bytes()[..8]),
            payload_len = traffic.payload.len(),
            is_for_us = (traffic.dest == *self.core.public_key()),
            "Processing incoming traffic packet"
        );

        if traffic.dest == *self.core.public_key() {
            {
                let mut router = self.router.write();
                router.reset_path_timeout(&from);
            }

            let sessions = self.core.sessions();
            match sessions.handle_data(&traffic.source, &traffic.payload) {
                HandleResult::Received { payload } => {
                    debug!(
                        from = %hex::encode(&from.as_bytes()[..8]),
                        source = %hex::encode(&traffic.source.as_bytes()[..8]),
                        payload_len = payload.len(),
                        "Session decrypted payload"
                    );
                    match classify_decrypted_payload(&payload) {
                        DecryptedPayload::Proto(proto) => {
                            if let Some(reply) =
                                self.core.handle_session_proto(&traffic.source, proto)
                            {
                                self.send_session_payload(traffic.source, reply, registry);
                            }
                        }
                        DecryptedPayload::Traffic(ipv6) => {
                            if let Err(e) = incoming_tx.send(ipv6.to_vec()) {
                                debug!(error = %e, "Failed to deliver decrypted packet to TUN channel");
                            }
                        }
                        DecryptedPayload::Empty | DecryptedPayload::Unknown => {
                            trace!("Ignoring empty or unknown session payload");
                        }
                    }
                }
                HandleResult::SendInit { dest, init } => {
                    match sessions.encrypt_init(&dest, &init) {
                        Ok(init_data) => self.send_encrypted_payload(dest, init_data, registry),
                        Err(e) => debug!(
                            dest = %hex::encode(&dest.as_bytes()[..8]),
                            error = %e,
                            "Failed to encrypt session init"
                        ),
                    }
                }
                HandleResult::SendAck {
                    dest,
                    ack,
                    buffered_data,
                } => {
                    match sessions.encrypt_ack(&dest, &ack) {
                        Ok(ack_data) => self.send_encrypted_payload(dest, ack_data, registry),
                        Err(e) => debug!(
                            dest = %hex::encode(&dest.as_bytes()[..8]),
                            error = %e,
                            "Failed to encrypt session ack"
                        ),
                    }
                    if let Some(buf) = buffered_data {
                        self.send_session_payload(dest, buf, registry);
                    }
                }
                HandleResult::SendBuffered { dest, data } => {
                    debug!(
                        from = %hex::encode(&from.as_bytes()[..8]),
                        dest = %hex::encode(&dest.as_bytes()[..8]),
                        "Session buffered data, sending back"
                    );
                    self.send_session_payload(dest, data, registry);
                }
                HandleResult::Ignored => {
                    debug!(
                        from = %hex::encode(&from.as_bytes()[..8]),
                        "Ignored traffic packet (possibly dummy or out of sequence)"
                    );
                }
                HandleResult::Error => {
                    debug!(from = %hex::encode(&from.as_bytes()[..8]), "Error handling traffic packet");
                }
            }
            return;
        }

        // Forward traffic towards destination
        self.forward_traffic(traffic, registry);
    }

    /// Handle a PathLookup packet.
    pub fn handle_path_lookup(&self, from: PublicKey, lookup: PathLookup, registry: &PeerRegistry) {
        let (self_xform, dest_xform, self_path, on_tree) = {
            let router = self.router.read();
            (
                router.transform_key(self.core.public_key()),
                router.transform_key(&lookup.dest),
                router.get_path(&self.core.public_key()),
                router.is_on_tree(&from),
            )
        };

        if !on_tree {
            trace!(
                from = %hex::encode(&from.as_bytes()[..8]),
                "Dropping path lookup from off-tree peer"
            );
            return;
        }

        // Continue the bloom multicast (ironwood `_sendMulticast` on lookup dest).
        self.broadcast_lookup(&lookup, registry, from);

        if dest_xform == self_xform {
            if let Some(self_path) = self_path {
                let mut info = PathNotifyInfo {
                    seq: current_epoch_seconds(),
                    path: self_path.clone(),
                    sig: Default::default(),
                };
                info.sign(self.core.private_key());

                let notify = PathNotify {
                    path: lookup.from.clone(),
                    watermark: u64::MAX,
                    source: *self.core.public_key(),
                    dest: lookup.source,
                    info,
                };
                self.forward_path_notify(notify, registry);
            }
        }
    }

    /// Forward a PathNotify packet.
    pub fn forward_path_notify(&self, mut notify: PathNotify, registry: &PeerRegistry) {
        let mut watermark = notify.watermark;
        if let Some(next) = self.next_hop_for_path(&notify.path, &mut watermark) {
            notify.watermark = watermark;
            self.send_control_packet(
                next,
                notify,
                WirePacketType::ProtoPathNotify,
                registry,
                true,
            );
            return;
        }

        if notify.dest != *self.core.public_key() {
            debug!(
                dest = %hex::encode(&notify.dest.as_bytes()[..8]),
                "No route for path notify"
            );
            return;
        }

        // Consume the notify for ourselves and forward any cached traffic now
        // that we have a usable path.
        let cached = {
            let mut router = self.router.write();
            router.handle_path_notify(&notify)
        };

        if let Some(mut traffic) = cached.map(|b| *b) {
            if traffic.path.is_empty() {
                traffic.path = notify.info.path.clone();
            }

            let self_path = self
                .get_path_for(&self.core.public_key())
                .unwrap_or_default();
            traffic.from = self_path;
            traffic.watermark = u64::MAX;

            self.forward_traffic(traffic, registry);
        }
    }

    /// Forward a PathBroken packet.
    pub fn forward_path_broken(&self, mut broken: PathBroken, registry: &PeerRegistry) {
        let mut watermark = broken.watermark;
        if let Some(next) = self.next_hop_for_path(&broken.path, &mut watermark) {
            broken.watermark = watermark;
            self.send_control_packet(
                next,
                broken,
                WirePacketType::ProtoPathBroken,
                registry,
                true,
            );
            return;
        }

        if broken.source != *self.core.public_key() {
            debug!(
                dest = %hex::encode(&broken.dest.as_bytes()[..8]),
                "No route for path broken"
            );
            return;
        }

        {
            let mut router = self.router.write();
            router.mark_path_broken(&broken.dest);
        }

        self.initiate_path_lookup(broken.dest, None, registry);
    }

    /// Send encrypted payload towards destination, performing routing lookup.
    fn send_encrypted_payload(&self, dest: PublicKey, data: Vec<u8>, registry: &PeerRegistry) {
        if let Some(traffic) = self.build_traffic(dest, data.clone()) {
            self.forward_traffic(traffic, registry);
            return;
        }

        // If we couldn't build a routed packet, start a lookup and cache the
        // traffic while we search for a path. This mirrors the Go pathfinder
        // behaviour.
        let traffic = Traffic::new(*self.core.public_key(), dest, data);
        self.initiate_path_lookup(dest, Some(traffic.clone()), registry);

        if let Some(tx) = registry.get(&dest) {
            // Fallback: direct send to known peer even if path missing
            self.send_traffic_to_peer(dest, traffic, &tx);
        } else {
            debug!(dest = %hex::encode(&dest.as_bytes()[..8]), "No route to destination");
        }
    }

    /// Build a traffic packet with routing metadata if the destination is known.
    fn build_traffic(&self, dest: PublicKey, data: Vec<u8>) -> Option<Traffic> {
        let router = self.router.read();
        let dest_path = router
            .get_path(&dest)
            .or_else(|| router.get_pathfinder_path(&dest))?;
        let self_path = router.get_path(&self.core.public_key()).unwrap_or_default();

        let mut traffic = Traffic::new(*self.core.public_key(), dest, data);
        traffic.path = dest_path;
        traffic.from = self_path;
        traffic.watermark = u64::MAX;
        Some(traffic)
    }

    fn forward_traffic(&self, mut traffic: Traffic, registry: &PeerRegistry) {
        let mut watermark = traffic.watermark;
        if let Some(next) = self.next_hop_for_path(&traffic.path, &mut watermark) {
            traffic.watermark = watermark;
            
            debug!(
                peer = %hex::encode(&next.as_bytes()[..8]),
                dest = %hex::encode(&traffic.dest.as_bytes()[..8]),
                registry_size = registry.len(),
                "Looking up next hop in peer registry"
            );
            
            if let Some(tx) = registry.get(&next) {
                let peer_hex = hex::encode(&next.as_bytes()[..8]);
                let dest_hex = hex::encode(&traffic.dest.as_bytes()[..8]);

                if let Some(addr) = yggdrasil_address::addr_for_key(&next) {
                    debug!(peer = %peer_hex, peer_addr = %addr, dest = %dest_hex, "Forwarding traffic to next hop");
                } else {
                    debug!(peer = %peer_hex, dest = %dest_hex, "Forwarding traffic to next hop");
                }
                self.send_traffic_to_peer(next, traffic, tx.value());
            } else {
                debug!(
                    peer = %hex::encode(&next.as_bytes()[..8]),
                    registry_keys = ?registry.iter().map(|e| hex::encode(&e.key().as_bytes()[..8])).collect::<Vec<_>>(),
                    "No channel for next hop in registry"
                );
            }
        } else {
            debug!(
                dest = %hex::encode(&traffic.dest.as_bytes()[..8]),
                "Dropping traffic with no route"
            );
        }
    }

    fn send_traffic_to_peer(
        &self,
        peer: PublicKey,
        traffic: Traffic,
        tx: &mpsc::Sender<OutgoingPacket>,
    ) {
        let mut payload = Vec::new();
        if let Err(e) = traffic.wire_encode(&mut payload) {
            debug!(peer = %hex::encode(&peer.as_bytes()[..8]), error = %e, "Failed to encode traffic packet");
            return;
        }

        let packet = OutgoingPacket {
            packet_type: WirePacketType::Traffic,
            payload: payload.clone(),
        };

        debug!(
            peer = %hex::encode(&peer.as_bytes()[..8]),
            dest = %hex::encode(&traffic.dest.as_bytes()[..8]),
            payload_len = payload.len(),
            "Sending traffic packet to peer channel"
        );

        self.send_with_backpressure(tx, packet, true, &peer);
    }

    fn send_with_backpressure(
        &self,
        tx: &mpsc::Sender<OutgoingPacket>,
        packet: OutgoingPacket,
        allow_drop: bool,
        peer: &PublicKey,
    ) {
        let packet_type = packet.packet_type;
        match tx.try_send(packet) {
            Ok(_) => {}
            Err(TrySendError::Full(packet)) => {
                if allow_drop {
                    debug!(peer = %hex::encode(&peer.as_bytes()[..8]), packet_type = ?packet_type, "Dropping packet due to backpressure");
                } else if let Err(e) = tx.blocking_send(packet) {
                    debug!(peer = %hex::encode(&peer.as_bytes()[..8]), packet_type = ?packet_type, error = %e, "Failed to deliver packet under backpressure");
                }
            }
            Err(TrySendError::Closed(_)) => {
                debug!(peer = %hex::encode(&peer.as_bytes()[..8]), packet_type = ?packet_type, "Peer channel closed while sending");
            }
        }
    }

    fn next_hop_for_path(&self, path: &[PeerPort], watermark: &mut u64) -> Option<PublicKey> {
        let router = self.router.read();
        router.lookup(path, watermark).map(|(peer, _port)| peer)
    }

    fn collect_actions_locked(&self, router: &mut Router) -> RouterActions {
        let requests = self.filter_sig_requests(router.pending_requests());
        let announcements = router.collect_announcements();
        let blooms = router.take_pending_blooms();
        RouterActions {
            sig_requests: requests,
            announcements,
            blooms,
        }
    }

    fn filter_sig_requests(
        &self,
        requests: Vec<(PublicKey, yggdrasil_wire::RouterSigReq)>,
    ) -> Vec<(PublicKey, yggdrasil_wire::RouterSigReq)> {
        let mut last = self.last_sig_requests.write();
        requests
            .into_iter()
            .filter(|(peer, req)| match last.get(peer) {
                Some((seq, nonce)) if *seq == req.seq && *nonce == req.nonce => false,
                _ => {
                    last.insert(*peer, (req.seq, req.nonce));
                    true
                }
            })
            .collect()
    }

    fn dispatch(&self, actions: RouterActions, registry: &PeerRegistry) {
        for (peer, req) in actions.sig_requests {
            self.send_control(
                peer,
                WirePacketType::ProtoSigReq,
                |buf| req.wire_encode(buf),
                registry,
                false,
            );
        }

        for (peer, ann) in actions.announcements {
            self.send_control(
                peer,
                WirePacketType::ProtoAnnounce,
                |buf| ann.wire_encode(buf),
                registry,
                false,
            );
        }

        for (peer, payload) in actions.blooms {
            if let Some(tx) = registry.get(&peer) {
                let packet = OutgoingPacket {
                    packet_type: WirePacketType::ProtoBloomFilter,
                    payload,
                };
                self.send_with_backpressure(tx.value(), packet, false, &peer);
            }
        }
    }

    /// Apply an inbound ProtoBloomFilter payload.
    pub fn handle_inbound_bloom(&self, from: PublicKey, data: Vec<u8>, registry: &PeerRegistry) {
        let actions = {
            let mut router = self.router.write();
            if let Err(e) = router.handle_inbound_bloom(&from, &data) {
                debug!(from = %hex::encode(&from.as_bytes()[..8]), error = %e, "Invalid bloom filter");
                return;
            }
            self.collect_actions_locked(&mut router)
        };
        self.dispatch(actions, registry);
    }

    /// Shared router lock for admin snapshots.
    pub fn router(&self) -> Arc<RwLock<Router>> {
        Arc::clone(&self.router)
    }

    fn send_control<F>(
        &self,
        peer: PublicKey,
        kind: WirePacketType,
        encode: F,
        registry: &PeerRegistry,
        allow_drop: bool,
    ) where
        F: FnOnce(&mut Vec<u8>) -> Result<(), WireError>,
    {
        if let Some(tx) = registry.get(&peer) {
            let mut payload = Vec::new();
            if let Err(e) = encode(&mut payload) {
                debug!(peer = %hex::encode(&peer.as_bytes()[..8]), error = %e, "Failed to encode control packet");
                return;
            }

            let packet = OutgoingPacket {
                packet_type: kind,
                payload,
            };

            self.send_with_backpressure(tx.value(), packet, allow_drop, &peer);
        } else {
            trace!(peer = %hex::encode(&peer.as_bytes()[..8]), "No peer channel for control packet");
        }
    }

    fn send_control_packet<P>(
        &self,
        peer: PublicKey,
        packet: P,
        kind: WirePacketType,
        registry: &PeerRegistry,
        allow_drop: bool,
    ) where
        P: WireEncode,
    {
        self.send_control(peer, kind, |buf| packet.wire_encode(buf), registry, allow_drop);
    }

    /// Bloom-multicast a PathLookup: only on-tree peers whose recv filter
    /// matches `lookup.dest` (ironwood `_sendMulticast`).
    fn broadcast_lookup(
        &self,
        lookup: &PathLookup,
        registry: &PeerRegistry,
        from: PublicKey,
    ) {
        let hops = {
            let router = self.router.read();
            router.multicast_peers_for(&from, &lookup.dest)
        };
        for peer in hops {
            let Some(tx) = registry.get(&peer) else {
                continue;
            };
            let mut payload = Vec::new();
            if let Err(e) = lookup.wire_encode(&mut payload) {
                debug!(peer = %hex::encode(&peer.as_bytes()[..8]), error = %e, "Failed to encode path lookup");
                continue;
            }

            let packet = OutgoingPacket {
                packet_type: WirePacketType::ProtoPathLookup,
                payload,
            };

            self.send_with_backpressure(tx.value(), packet, true, &peer);
        }
    }

    /// Initiate a lookup for the given destination key (which may be partial/transformed).
    fn initiate_path_lookup(
        &self,
        dest: PublicKey,
        maybe_traffic: Option<Traffic>,
        registry: &PeerRegistry,
    ) {
        let lookup = {
            let mut router = self.router.write();
            let xform = router.transform_key(&dest);

            if !router.should_send_lookup_for(&dest, &xform) {
                return;
            }

            let from_path = router.get_path(&self.core.public_key()).unwrap_or_default();

            router.mark_lookup_sent_for(dest, xform);

            if let Some(tr) = maybe_traffic {
                router.cache_rumor_traffic(xform, tr);
            }

            PathLookup {
                source: *self.core.public_key(),
                dest,
                from: from_path,
            }
        };

        self.broadcast_lookup(&lookup, registry, *self.core.public_key());
    }

    fn get_path_for(&self, key: &PublicKey) -> Option<Vec<PeerPort>> {
        let router = self.router.read();
        router.get_path(key)
    }
}

fn current_epoch_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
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
        routing.set_session_mtu(1280);
        let packet = sample_ipv6(2000);
        let registry: PeerRegistry = Arc::new(DashMap::new());
        let ptb = routing
            .handle_outgoing_ipv6_packet(&packet, &registry)
            .expect("packet too big");
        assert_eq!(ptb[0] >> 4, 6);
        assert_eq!(ptb[6], 58);
        assert_eq!(ptb[40], 2);
        assert_eq!(&ptb[44..48], &1280u32.to_be_bytes());
        assert!(
            routing
                .handle_outgoing_ipv6_packet(&sample_ipv6(40), &registry)
                .is_none()
        );
    }

    fn encode_bloom(bloom: &RoutingBloom) -> Vec<u8> {
        let mut encoded = Vec::new();
        WireBloom::from_bloom(bloom)
            .wire_encode(&mut encoded)
            .unwrap();
        encoded
    }

    fn encode_bloom_with_key(key: &PublicKey) -> Vec<u8> {
        let mut bloom = RoutingBloom::new();
        bloom.add_key(key);
        encode_bloom(&bloom)
    }

    #[test]
    fn path_lookup_flood_only_goes_to_peers_whose_recv_bloom_matches() {
        let core = Arc::new(Core::with_private_key(PrivateKey::generate()).unwrap());
        let routing = RoutingRuntime::new(Arc::clone(&core));
        let dest = PrivateKey::generate().public_key();
        let from_peer = PrivateKey::generate().public_key();
        let hit_peer = PrivateKey::generate().public_key();
        let miss_peer = PrivateKey::generate().public_key();

        let xform = {
            let router_lock = routing.router();
            let mut router = router_lock.write();
            router.add_peer(from_peer, 0);
            router.add_peer(hit_peer, 0);
            router.add_peer(miss_peer, 0);
            router.set_on_tree(&from_peer, true);
            router.set_on_tree(&hit_peer, true);
            router.set_on_tree(&miss_peer, true);
            router.transform_key(&dest)
        };
        let registry: PeerRegistry = Arc::new(DashMap::new());
        routing.handle_inbound_bloom(hit_peer, encode_bloom_with_key(&xform), &registry);
        routing.handle_inbound_bloom(miss_peer, encode_bloom(&RoutingBloom::new()), &registry);
        routing.handle_inbound_bloom(from_peer, encode_bloom_with_key(&xform), &registry);

        let (tx_hit, mut rx_hit) = mpsc::channel(8);
        let (tx_miss, mut rx_miss) = mpsc::channel(8);
        let (tx_from, mut rx_from) = mpsc::channel(8);
        registry.insert(hit_peer, tx_hit);
        registry.insert(miss_peer, tx_miss);
        registry.insert(from_peer, tx_from);

        let lookup = PathLookup {
            source: from_peer,
            dest,
            from: vec![],
        };
        routing.handle_path_lookup(from_peer, lookup, &registry);

        let hit = rx_hit.try_recv().expect("matching peer must get PathLookup");
        assert_eq!(hit.packet_type, WirePacketType::ProtoPathLookup);
        let mut slice = hit.payload.as_slice();
        let decoded = PathLookup::wire_decode(&mut slice).unwrap();
        assert_eq!(decoded.dest, dest);
        assert!(
            rx_miss.try_recv().is_err(),
            "peer whose recv filter misses dest must not get the lookup"
        );
        assert!(
            rx_from.try_recv().is_err(),
            "lookup must not be reflected to the sending peer"
        );

        // Originating a lookup (from self) also consults recv filters.
        routing.initiate_path_lookup(dest, None, &registry);
        let hit = rx_hit
            .try_recv()
            .expect("originated lookup still bloom-filtered");
        assert_eq!(hit.packet_type, WirePacketType::ProtoPathLookup);
        assert!(rx_miss.try_recv().is_err());
    }
}
