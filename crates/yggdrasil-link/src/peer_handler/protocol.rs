//! Per-connection protocol state. The stream loop owns framing and counters.

use super::{LinkError, PeerEvent};
use std::time::Duration;
use tokio::io::AsyncWrite;
use tokio::time::Instant;
use tracing::warn;
use yggdrasil_types::{PeerPort, PrivateKey, PublicKey};
use yggdrasil_wire::{
    FramedPacket, PathNotify, RouterAnnounce, RouterSigReq, RouterSigRes, WireDecode, WireEncode,
    WirePacketType, flush_writer, write_frame_with_payload,
};

pub(super) struct PeerProtocol {
    local: PrivateKey,
    remote: PublicKey,
    port: PeerPort,
    last_request: Option<Instant>,
}

impl PeerProtocol {
    pub(super) fn new(local: PrivateKey, remote: PublicKey, port: PeerPort) -> Self {
        Self {
            local,
            remote,
            port,
            last_request: None,
        }
    }

    pub(super) fn sending(&mut self, kind: WirePacketType) {
        if kind == WirePacketType::ProtoSigReq {
            self.last_request = Some(Instant::now());
        }
    }

    pub(super) fn disconnected(&self, error: String) -> PeerEvent {
        PeerEvent::Disconnected {
            key: self.remote,
            peer_port: self.port,
            error: Some(error),
        }
    }

    pub(super) async fn receive(
        &mut self,
        packet: FramedPacket,
        writer: &mut (impl AsyncWrite + Unpin),
    ) -> Result<Option<PeerEvent>, LinkError> {
        let from = self.remote;
        let payload = packet.payload;
        let event = match packet.packet_type {
            WirePacketType::Dummy | WirePacketType::KeepAlive => return Ok(None),
            WirePacketType::ProtoSigReq => {
                let req = decode(&payload, "sig request")?;
                self.reply(&req, writer).await?;
                PeerEvent::SigRequest { from, req }
            }
            WirePacketType::ProtoSigRes => {
                let res = decode(&payload, "sig response")?;
                let rtt = self
                    .last_request
                    .take()
                    .map(|t| t.elapsed())
                    .unwrap_or(Duration::ZERO);
                // The router checks the response against its outstanding request.
                PeerEvent::SigResponse { from, res, rtt }
            }
            WirePacketType::ProtoAnnounce => {
                let announce: RouterAnnounce = decode(&payload, "announce")?;
                if !announce.check() {
                    warn!("Invalid router announcement, ignoring");
                    return Ok(None);
                }
                PeerEvent::Announce { from, announce }
            }
            WirePacketType::ProtoBloomFilter => PeerEvent::BloomFilter {
                from,
                data: payload,
            },
            WirePacketType::ProtoPathLookup => PeerEvent::PathLookup {
                from,
                lookup: decode(&payload, "path lookup")?,
            },
            WirePacketType::ProtoPathNotify => {
                let notify: PathNotify = decode(&payload, "path notify")?;
                if !notify.check() {
                    warn!("Invalid path notify signature, ignoring");
                    return Ok(None);
                }
                PeerEvent::PathNotify { from, notify }
            }
            WirePacketType::ProtoPathBroken => PeerEvent::PathBroken {
                from,
                broken: decode(&payload, "path broken")?,
            },
            WirePacketType::Traffic => PeerEvent::Traffic {
                from,
                traffic: decode(&payload, "traffic")?,
            },
        };
        Ok(Some(event))
    }

    async fn reply(
        &self,
        req: &RouterSigReq,
        writer: &mut (impl AsyncWrite + Unpin),
    ) -> Result<(), LinkError> {
        let res = RouterSigRes::signed(req.clone(), self.port, &self.remote, &self.local);
        let mut payload = Vec::with_capacity(res.wire_size());
        res.wire_encode(&mut payload)
            .map_err(|e| LinkError::Protocol(format!("Failed to encode sig response: {e:?}")))?;
        write_frame_with_payload(writer, WirePacketType::ProtoSigRes, &payload)
            .await
            .map_err(|e| LinkError::Protocol(format!("Failed to send sig response: {e:?}")))?;
        flush_writer(writer)
            .await
            .map_err(|e| LinkError::Protocol(format!("Failed to flush: {e:?}")))
    }
}

fn decode<T: WireDecode>(mut payload: &[u8], kind: &str) -> Result<T, LinkError> {
    T::wire_decode(&mut payload)
        .map_err(|e| LinkError::Protocol(format!("Failed to decode {kind}: {e:?}")))
}
