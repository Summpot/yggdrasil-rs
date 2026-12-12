//! Per-stream observation state shared by the I/O loop and status readers.
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Metrics for a live link connection.
#[derive(Debug)]
pub struct LinkMetrics {
    /// Bytes received.
    pub rx: AtomicU64,
    /// Bytes transmitted.
    pub tx: AtomicU64,
    /// Receive rate in bytes/sec (updated on the 1s tick).
    pub rx_rate: AtomicU64,
    /// Transmit rate in bytes/sec (updated on the 1s tick).
    pub tx_rate: AtomicU64,
    previous: parking_lot::Mutex<Sample>,
    /// Whether the connection is still alive.
    pub alive: AtomicBool,
    /// Last measured RTT in microseconds.
    pub rtt_us: AtomicU64,
}

#[derive(Debug)]
struct Sample {
    rx: u64,
    tx: u64,
    at: Instant,
}

impl LinkMetrics {
    pub(crate) fn new() -> Self {
        Self {
            rx: AtomicU64::new(0),
            tx: AtomicU64::new(0),
            rx_rate: AtomicU64::new(0),
            tx_rate: AtomicU64::new(0),
            previous: parking_lot::Mutex::new(Sample {
                rx: 0,
                tx: 0,
                at: Instant::now(),
            }),
            alive: AtomicBool::new(true),
            rtt_us: AtomicU64::new(0),
        }
    }

    /// Recompute RX/TX rates from the byte counters if `min_elapsed` has passed.
    pub fn tick_rates(&self, min_elapsed: Duration) {
        let mut previous = self.previous.lock();
        let elapsed = previous.at.elapsed();
        if elapsed < min_elapsed {
            return;
        }
        let secs = elapsed.as_secs_f64().max(0.001);
        let rx = self.rx.load(Ordering::Relaxed);
        let tx = self.tx.load(Ordering::Relaxed);
        let rate = |bytes: u64, prev| (bytes.saturating_sub(prev) as f64 / secs) as u64;
        self.rx_rate.store(rate(rx, previous.rx), Ordering::Relaxed);
        self.tx_rate.store(rate(tx, previous.tx), Ordering::Relaxed);
        *previous = Sample {
            rx,
            tx,
            at: Instant::now(),
        };
    }

    pub(crate) fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    pub(crate) fn record_rtt(&self, rtt: Duration) {
        self.rtt_us.store(rtt.as_micros() as u64, Ordering::Relaxed);
    }
}
