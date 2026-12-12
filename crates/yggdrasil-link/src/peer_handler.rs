//! Peer connection handler.
//!
//! Manages the lifecycle of a single peer connection, including:
//! - Reading and writing framed packets
//! - Dispatching packets to appropriate handlers
//! - Sending keep-alive packets
//! - Handling router protocol exchanges

use std::sync::{Arc, atomic::Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, BufReader, BufWriter};
use tokio::sync::mpsc;
use tokio::time::interval;
use tracing::{debug, trace};
use yggdrasil_types::{PeerPort, PrivateKey, PublicKey, WireError};
use yggdrasil_wire::{
    PathBroken, PathLookup, PathNotify, RouterAnnounce, RouterSigReq, RouterSigRes, Traffic,
    WirePacket, WirePacketType, flush_writer, read_frame, write_frame_with_payload,
};

use crate::LinkError;
use crate::metrics::LinkMetrics;

mod protocol;
use protocol::PeerProtocol;

/// Peer connection state.
pub struct PeerHandler<S> {
    /// The underlying TLS stream.
    stream: S,
    protocol: PeerProtocol,
    /// Channel to send outgoing packets.
    outgoing_rx: mpsc::Receiver<OutgoingPacket>,
    /// Channel to receive events.
    event_tx: mpsc::UnboundedSender<PeerEvent>,
    /// Keep-alive interval.
    keep_alive_interval: Duration,
    /// Optional metrics collector for this connection.
    metrics: Option<Arc<LinkMetrics>>,
}

/// Outgoing packet to send to a peer.
#[derive(Debug)]
pub struct OutgoingPacket {
    /// The packet type.
    pub packet_type: WirePacketType,
    /// The encoded payload.
    pub payload: Vec<u8>,
}

impl OutgoingPacket {
    /// Encode the message with its declared frame tag. The public fields
    /// also support already encoded payloads such as bloom filter updates.
    pub fn encode<T: WirePacket>(message: &T) -> Result<Self, WireError> {
        let mut payload = Vec::with_capacity(message.wire_size());
        message.wire_encode(&mut payload)?;
        Ok(Self {
            packet_type: T::TYPE,
            payload,
        })
    }
}

/// Event from a peer connection.
#[derive(Debug)]
pub enum PeerEvent {
    /// Received a signature request.
    SigRequest { from: PublicKey, req: RouterSigReq },
    /// Received a signature response.
    SigResponse {
        from: PublicKey,
        res: RouterSigRes,
        rtt: Duration,
    },
    /// Received a router announcement.
    Announce {
        from: PublicKey,
        announce: RouterAnnounce,
    },
    /// Received a bloom filter update.
    BloomFilter { from: PublicKey, data: Vec<u8> },
    /// Received a path lookup request.
    PathLookup { from: PublicKey, lookup: PathLookup },
    /// Received a path notification.
    PathNotify { from: PublicKey, notify: PathNotify },
    /// Received a path broken notification.
    PathBroken { from: PublicKey, broken: PathBroken },
    /// Received traffic.
    Traffic { from: PublicKey, traffic: Traffic },
    /// Peer disconnected.
    Disconnected {
        key: PublicKey,
        peer_port: PeerPort,
        error: Option<String>,
    },
}

/// Create peer handler channels.
pub fn create_peer_channels() -> (
    mpsc::Sender<OutgoingPacket>,
    mpsc::Receiver<OutgoingPacket>,
    mpsc::UnboundedSender<PeerEvent>,
    mpsc::UnboundedReceiver<PeerEvent>,
) {
    const OUTGOING_CHANNEL_CAPACITY: usize = 512;
    let (outgoing_tx, outgoing_rx) = mpsc::channel(OUTGOING_CHANNEL_CAPACITY);
    let (event_tx, event_rx) = mpsc::unbounded_channel();
    (outgoing_tx, outgoing_rx, event_tx, event_rx)
}

impl<S> PeerHandler<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    /// Create a new peer handler.
    pub fn new(
        stream: S,
        private_key: PrivateKey,
        remote_key: PublicKey,
        peer_port: PeerPort,
        outgoing_rx: mpsc::Receiver<OutgoingPacket>,
        event_tx: mpsc::UnboundedSender<PeerEvent>,
    ) -> Self {
        Self {
            stream,
            protocol: PeerProtocol::new(private_key, remote_key, peer_port),
            outgoing_rx,
            event_tx,
            keep_alive_interval: Duration::from_secs(2),
            metrics: None,
        }
    }

    /// Attach a metrics collector for byte counters and liveness tracking.
    pub fn with_metrics(mut self, metrics: Arc<LinkMetrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Run the peer handler loop.
    pub async fn run(self) -> Result<(), LinkError> {
        let (reader, writer) = tokio::io::split(self.stream);
        let mut reader = BufReader::new(reader);
        let mut writer = BufWriter::new(writer);

        let mut protocol = self.protocol;
        let mut outgoing_rx = self.outgoing_rx;

        // Keep-alive timer
        let mut keep_alive = interval(self.keep_alive_interval);
        keep_alive.reset(); // Reset to avoid immediate tick

        let error = 'connection: loop {
            // A partially consumed varint or frame body belongs to this read.
            // Sending a packet or a keepalive must not discard its progress.
            let frame = read_frame(&mut reader);
            tokio::pin!(frame);
            let packet = loop {
                let outgoing = tokio::select! {
                    incoming = &mut frame => match incoming {
                        Ok(packet) => break packet,
                        Err(e) => break 'connection format!("{e:?}"),
                    },
                    Some(outgoing) = outgoing_rx.recv() => outgoing,
                    _ = keep_alive.tick() => {
                        trace!("Sending keep-alive");
                        OutgoingPacket { packet_type: WirePacketType::KeepAlive, payload: Vec::new() }
                    }
                };
                if let Some(metrics) = &self.metrics {
                    metrics
                        .tx
                        .fetch_add(outgoing.payload.len() as u64, Ordering::Relaxed);
                }
                protocol.sending(outgoing.packet_type);
                if let Err(e) =
                    write_frame_with_payload(&mut writer, outgoing.packet_type, &outgoing.payload)
                        .await
                {
                    break 'connection format!("{e:?}");
                }
                if let Err(e) = flush_writer(&mut writer).await {
                    break 'connection format!("flush error: {e:?}");
                }
            };
            trace!(packet_type = ?packet.packet_type, payload_len = packet.payload.len(), "Received packet from peer");
            if let Some(metrics) = &self.metrics {
                metrics
                    .rx
                    .fetch_add(packet.payload.len() as u64, Ordering::Relaxed);
            }
            match protocol.receive(packet, &mut writer).await {
                Ok(Some(event)) => {
                    // The remote signature contains its own port. The local
                    // metric belongs to this stream even if that port differs.
                    if let (Some(metrics), PeerEvent::SigResponse { rtt, .. }) =
                        (&self.metrics, &event)
                    {
                        metrics.record_rtt(*rtt);
                    }
                    let _ = self.event_tx.send(event);
                }
                Ok(None) => {}
                Err(e) => debug!(error = %e, "Failed to handle packet"),
            }
        };

        debug!(%error, "Peer connection closing");
        let _ = self.event_tx.send(protocol.disconnected(error));
        Ok(())
    }
}
