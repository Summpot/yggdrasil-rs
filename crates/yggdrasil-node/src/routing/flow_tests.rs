//! Drive the actual session and traffic codecs without a TUN or a socket.
use std::sync::Arc;

use crate::Core;
use crate::proto::{
    PROTO_NODEINFO_REQUEST, PROTO_NODEINFO_RESPONSE, SESSION_PROTO, wrap_session_traffic,
};
use tokio::sync::mpsc;
use yggdrasil_link::OutgoingPacket;
use yggdrasil_session::{HandleResult, SessionType};
use yggdrasil_types::{PrivateKey, PublicKey};
use yggdrasil_wire::{Traffic, WireDecode, WirePacketType};

use super::RoutingRuntime;

fn node() -> RoutingRuntime {
    RoutingRuntime::new(Arc::new(
        Core::with_private_key(PrivateKey::generate()).unwrap(),
    ))
}

async fn connect(node: &RoutingRuntime, peer: PublicKey) -> mpsc::Receiver<OutgoingPacket> {
    let (tx, mut rx) = mpsc::channel(16);
    node.register_peer(peer, 1, 0, tx).await;
    while let Ok(packet) = rx.try_recv() {
        assert_ne!(packet.packet_type, WirePacketType::Traffic);
    }
    rx
}

fn take(rx: &mut mpsc::Receiver<OutgoingPacket>, kind: SessionType) -> Traffic {
    let packet = rx.try_recv().expect("expected encrypted traffic");
    assert_eq!(packet.packet_type, WirePacketType::Traffic);
    let mut bytes = packet.payload.as_slice();
    let traffic = Traffic::wire_decode(&mut bytes).unwrap();
    assert!(bytes.is_empty());
    assert_eq!(SessionType::from_byte(traffic.payload[0]), Some(kind));
    traffic
}

#[tokio::test]
async fn first_packet_waits_for_ack_and_replay_never_reaches_tun() {
    let (a, b, transit) = (node(), node(), node());
    let alice = *a.core().public_key();
    let bob = *b.core().public_key();
    // Each peer is directly connected but has not yet announced a route.
    let mut ab = connect(&a, bob).await;
    let mut ba = connect(&b, alice).await;
    let (tun, mut rx) = mpsc::channel(8);

    let mut packet = vec![0x45; 1280];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&1240u16.to_be_bytes());
    packet[8..24].copy_from_slice(a.core().address().as_bytes());
    packet[24..40].copy_from_slice(b.core().address().as_bytes());
    a.send_session_payload(bob, wrap_session_traffic(&packet));
    let init = take(&mut ab, SessionType::Init);
    assert_eq!((init.source, init.dest), (alice, bob));
    assert!(ab.try_recv().is_err());

    b.handle_incoming_traffic(alice, init, &tun);
    let ack = take(&mut ba, SessionType::Ack);
    assert_eq!((ack.source, ack.dest), (bob, alice));
    assert!(rx.try_recv().is_err());

    a.handle_incoming_traffic(bob, ack, &tun);
    let traffic = take(&mut ab, SessionType::Traffic);
    assert!(
        !traffic
            .payload
            .windows(packet.len())
            .any(|window| window == packet)
    );
    transit.handle_incoming_traffic(alice, traffic.clone(), &tun);
    assert!(transit.core().sessions().list_sessions().is_empty());
    assert!(rx.try_recv().is_err());
    b.handle_incoming_traffic(alice, traffic.clone(), &tun);
    assert_eq!(rx.try_recv().unwrap(), packet);
    b.handle_incoming_traffic(alice, traffic, &tun);
    assert!(rx.try_recv().is_err());

    // Proto replies use the established encrypted session and never go to TUN.
    a.send_session_payload(bob, vec![SESSION_PROTO, PROTO_NODEINFO_REQUEST]);
    b.handle_incoming_traffic(alice, take(&mut ab, SessionType::Traffic), &tun);
    let reply = take(&mut ba, SessionType::Traffic);
    let HandleResult::Received { payload } = a.core().sessions().handle_data(&bob, &reply.payload)
    else {
        panic!("missing nodeinfo reply")
    };
    assert_eq!(&payload[..2], &[SESSION_PROTO, PROTO_NODEINFO_RESPONSE]);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&payload[2..]).unwrap(),
        b.core().node_info()
    );
    assert!(rx.try_recv().is_err());
    assert!(ab.try_recv().is_err());
    assert!(ba.try_recv().is_err());
}

#[tokio::test]
async fn direct_peer_gets_its_ack_while_both_nodes_still_advertise_themselves_as_root() {
    use yggdrasil_wire::{RouterAnnounce, RouterSigReq, RouterSigRes};

    let (a, b) = (node(), node());
    let alice = *a.core().public_key();
    let bob = *b.core().public_key();
    let mut ab = connect(&a, bob).await;
    let mut ba = connect(&b, alice).await;
    let res = RouterSigRes::signed(RouterSigReq::new(1, 2), 0, &alice, a.core().private_key());
    let ann = RouterAnnounce {
        key: alice,
        parent: alice,
        sig: res.psig,
        sig_res: res,
    };
    assert!(b.router.write().handle_announce(&alice, &ann));
    assert_eq!(b.router.read().get_path(&alice), Some(vec![]));
    assert_eq!(b.router.read().get_path(&bob), Some(vec![]));

    let (incoming, _packets) = mpsc::channel(1);
    a.send_session_payload(bob, vec![SESSION_PROTO, PROTO_NODEINFO_REQUEST]);
    b.handle_incoming_traffic(alice, take(&mut ab, SessionType::Init), &incoming);
    let ack = take(&mut ba, SessionType::Ack);
    assert_eq!(ack.dest, alice);
    assert_eq!(ack.watermark, 1);
    a.handle_incoming_traffic(bob, ack, &incoming);
    assert_eq!(take(&mut ab, SessionType::Traffic).dest, bob);
}

// Advertise the direct peer as our child. Another destination is below it.
#[tokio::test]
async fn signed_path_releases_one_cached_packet_and_forwarding_lowers_the_watermark() {
    use yggdrasil_wire::{PathNotify, PathNotifyInfo, RouterAnnounce, RouterSigReq, RouterSigRes};

    let root = node();
    let relay = PrivateKey::generate();
    let peer = relay.public_key();
    let child = PrivateKey::generate();
    let dest = child.public_key();
    let me = *root.core().public_key();
    let mut rx = connect(&root, peer).await;
    let res = RouterSigRes::signed(RouterSigReq::new(1, 2), 1, &peer, root.core().private_key());
    let ann = RouterAnnounce {
        key: peer,
        parent: me,
        sig: relay.sign(&res.bytes_for_sig(&peer, &me)),
        sig_res: res,
    };
    assert!(root.router.write().handle_announce(&peer, &ann));

    let path = vec![1, 7];
    let mut info = PathNotifyInfo {
        seq: 12,
        path: path.clone(),
        sig: Default::default(),
    };
    info.sign(&child);
    let notify = PathNotify {
        path: vec![],
        source: dest,
        dest: me,
        watermark: u64::MAX,
        info,
    };
    let data = vec![SessionType::Traffic as u8, 3, 4];
    root.send_encrypted_payload(dest, data.clone());
    let mut forged = notify.clone();
    forged.info.path[1] = 8;
    root.forward_path_notify(forged);
    assert!(rx.try_recv().is_err());
    assert!(root.router.read().get_pathfinder_path(&dest).is_none());

    let address = yggdrasil_address::addr_for_key(&dest).unwrap();
    assert_eq!(root.router.read().key_for_address(&address), None);
    root.forward_path_notify(notify.clone());
    assert_eq!(root.router.read().key_for_address(&address), Some(dest));
    let traffic = take(&mut rx, SessionType::Traffic);
    assert_eq!(traffic.path, path);
    assert_eq!(traffic.source, me);
    assert_eq!(traffic.dest, dest);
    assert_eq!(traffic.payload, data);
    assert_eq!(traffic.watermark, 2);

    root.forward_path_notify(notify);
    root.forward_traffic(traffic.clone());
    assert!(rx.try_recv().is_err(), "replay or loop forwarded");
    root.send_encrypted_payload(dest, data);
    assert_eq!(take(&mut rx, SessionType::Traffic), traffic);
}
