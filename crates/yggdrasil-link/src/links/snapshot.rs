//! Convert live connections and configured, disconnected peers to public status.
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use yggdrasil_types::{PeerPort, PublicKey};

use super::{LinkInfo, LinkState, LinkType, Links};

/// Snapshot of a connection and its counters.
#[derive(Debug, Clone)]
pub struct LinkSummary {
    pub info: LinkInfo,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_rate: u64,
    pub tx_rate: u64,
    pub alive: bool,
    pub rtt_us: u64,
}

impl Links {
    /// Get information about all tracked links, including down persistent peers.
    pub fn get_links(&self) -> Vec<LinkSummary> {
        self.links
            .read()
            .iter()
            .filter_map(|(uri, state)| state.summary(uri))
            .collect()
    }

    /// Count active connections.
    pub fn connection_count(&self) -> usize {
        let links = self.links.read();
        links.values().filter(|state| state.conn.is_some()).count()
    }

    /// Update the RTT measurement for a connection identified by peer key and port.
    pub fn update_rtt(&self, key: &PublicKey, port: PeerPort, rtt: Duration) {
        let links = self.links.read();

        // Public callers may supply the remote port. Prefer the exact
        // connection and retain the original key-only fallback.
        if let Some(conn) = links
            .values()
            .filter_map(|state| state.conn.as_ref())
            .filter(|c| c.info.remote_key == *key)
            .min_by_key(|c| c.info.peer_port != port)
        {
            conn.metrics.record_rtt(rtt);
        }
    }

    /// Add RX/TX bytes on live links (tests and rate-tick proof).
    pub fn add_test_bytes(&self, rx: u64, tx: u64) {
        let links = self.links.read();
        for state in links.values() {
            if let Some(c) = &state.conn {
                c.metrics.rx.fetch_add(rx, Ordering::Relaxed);
                c.metrics.tx.fetch_add(tx, Ordering::Relaxed);
            }
        }
    }

    /// Force a rate tick ignoring the 1s minimum (tests).
    pub fn force_tick_rates(&self) {
        let links = self.links.read();
        for state in links.values() {
            if let Some(c) = &state.conn {
                c.metrics.tick_rates(Duration::from_millis(0));
            }
        }
    }
}

impl LinkState {
    fn summary(&self, uri: &str) -> Option<LinkSummary> {
        let Some(conn) = &self.conn else {
            return (self.link_type == LinkType::Persistent).then(|| self.down_summary(uri));
        };
        let metrics = &conn.metrics;
        metrics.tick_rates(Duration::from_secs(1));
        let mut info = conn.info.clone();
        info.last_error = self.last_error.clone();
        info.last_error_time = self.last_error_time;
        Some(LinkSummary {
            info,
            rx_bytes: metrics.rx.load(Ordering::Relaxed),
            tx_bytes: metrics.tx.load(Ordering::Relaxed),
            rx_rate: metrics.rx_rate.load(Ordering::Relaxed),
            tx_rate: metrics.tx_rate.load(Ordering::Relaxed),
            alive: metrics.alive.load(Ordering::Relaxed),
            rtt_us: metrics.rtt_us.load(Ordering::Relaxed),
        })
    }

    fn down_summary(&self, uri: &str) -> LinkSummary {
        let dummy = SocketAddr::from(([0, 0, 0, 0], 0));
        LinkSummary {
            info: LinkInfo {
                uri: uri.to_owned(),
                remote_key: PublicKey::from([0u8; 32]),
                remote_addr_v6: String::new(),
                remote_addr: dummy,
                local_addr: dummy,
                peer_port: 0,
                link_type: self.link_type,
                protocol: self.protocol.clone(),
                outbound: true,
                priority: 0,
                established: Instant::now(),
                last_error: self.last_error.clone(),
                last_error_time: self.last_error_time,
            },
            rx_bytes: 0,
            tx_bytes: 0,
            rx_rate: 0,
            tx_rate: 0,
            alive: false,
            rtt_us: 0,
        }
    }
}
