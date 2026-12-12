//! Pathfinder for discovering routes to destinations.

use std::collections::HashMap;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use yggdrasil_types::{PeerPort, PrivateKey, PublicKey};
use yggdrasil_wire::{PathNotify, PathNotifyInfo, Traffic};

use crate::RouterConfig;
use crate::types::{PathInfo, PathRumor};

/// Pathfinder manages route discovery and caching.
pub struct Pathfinder {
    /// Our current signed path info
    pub info: PathNotifyInfo,
    /// Known paths to destinations
    pub paths: HashMap<PublicKey, PathInfo>,
    /// Rumors about destinations (before confirmation)
    pub rumors: HashMap<PublicKey, PathRumor>,
    /// Configuration
    config: RouterConfig,
}

impl Pathfinder {
    /// Create a new pathfinder.
    pub fn new(config: RouterConfig) -> Self {
        Self {
            info: PathNotifyInfo {
                seq: 0,
                path: Vec::new(),
                sig: Default::default(),
            },
            paths: HashMap::new(),
            rumors: HashMap::new(),
            config,
        }
    }

    /// Sign our current path info with the given key.
    pub fn sign_info(&mut self, key: &PrivateKey) {
        self.info.sign(key);
    }

    /// Update our path info.
    pub fn update_info(&mut self, path: Vec<PeerPort>, key: &PrivateKey) {
        self.info = Self::signed_info(path, key);
    }

    /// Sign a local snapshot for a path response. The sequence on the wire
    /// uses Unix seconds, independent of the monotonic cache timers.
    pub fn signed_info(path: Vec<PeerPort>, key: &PrivateKey) -> PathNotifyInfo {
        let mut info = PathNotifyInfo {
            seq: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            path,
            sig: Default::default(),
        };
        info.sign(key);
        info
    }

    /// The plain lookup API only consults known paths.
    pub fn should_send_lookup(&self, dest: &PublicKey) -> bool {
        self.lookup_due(dest, None)
    }

    /// Known paths take precedence over rumors sharing a transformed key.
    pub fn should_send_lookup_for(&self, dest: &PublicKey, xform: &PublicKey) -> bool {
        self.lookup_due(dest, Some(xform))
    }

    fn lookup_due(&self, dest: &PublicKey, xform: Option<&PublicKey>) -> bool {
        if let Some(path) = self.paths.get(dest) {
            return path.broken || path.req_time.elapsed() >= self.config.path_throttle;
        }
        xform.is_none_or(|key| self.rumor_due(key))
    }

    fn rumor_due(&self, xform: &PublicKey) -> bool {
        self.rumors
            .get(xform)
            .is_none_or(|rumor| rumor.send_time.elapsed() >= self.config.path_throttle)
    }

    /// Record a lookup only if the path is already known.
    pub fn mark_lookup_sent(&mut self, dest: PublicKey) {
        self.record_lookup(dest, None);
    }

    /// Record a lookup, starting a rumor for an unknown path.
    pub fn mark_lookup_sent_for(&mut self, dest: PublicKey, xform: PublicKey) {
        self.record_lookup(dest, Some(xform));
    }

    fn record_lookup(&mut self, dest: PublicKey, xform: Option<PublicKey>) {
        if let Some(info) = self.paths.get_mut(&dest) {
            info.req_time = Instant::now();
        } else if let Some(key) = xform {
            self.record_rumor(key);
        }
    }

    fn record_rumor(&mut self, xform: PublicKey) {
        self.rumors
            .entry(xform)
            .and_modify(|r| r.send_time = Instant::now())
            .or_default();
    }

    /// Handle a path notification response.
    pub fn handle_notify(
        &mut self,
        notify: &PathNotify,
        our_key: &PublicKey,
        xform_key: impl Fn(&PublicKey) -> PublicKey,
    ) -> bool {
        if notify.dest != *our_key || !notify.check() {
            return false;
        }
        let source = notify.source;
        if self
            .paths
            .get(&source)
            .is_some_and(|existing| notify.info.seq <= existing.seq)
        {
            return false;
        }

        // A signed path can arrive unsolicited. Only a matching rumor has
        // traffic to replay, now addressed to the confirmed full key.
        let mut path = PathInfo::new(notify.info.path.clone(), notify.info.seq);
        path.traffic = self
            .rumors
            .remove(&xform_key(&source))
            .and_then(|r| r.traffic);
        if let Some(traffic) = &mut path.traffic {
            traffic.dest = source;
        }
        self.paths.insert(source, path);
        true
    }

    /// Get the path for a destination, if known.
    pub fn get_path(&self, dest: &PublicKey) -> Option<&Vec<PeerPort>> {
        self.paths
            .get(dest)
            .filter(|info| !info.broken)
            .map(|info| &info.path)
    }

    /// Snapshot of known paths: `(dest, path, sequence)`.
    pub fn list_paths(&self) -> Vec<(PublicKey, Vec<PeerPort>, u64)> {
        self.paths
            .iter()
            .map(|(k, info)| (*k, info.path.clone(), info.seq))
            .collect()
    }

    /// Install a path entry.
    pub fn install_path(&mut self, dest: PublicKey, path: Vec<PeerPort>, seq: u64) {
        self.paths.insert(dest, PathInfo::new(path, seq));
    }

    /// Check if we have a path to a destination.
    pub fn has_path(&self, dest: &PublicKey) -> bool {
        self.paths.contains_key(dest)
    }

    /// Mark a path as broken.
    pub fn mark_broken(&mut self, dest: &PublicKey) {
        if let Some(info) = self.paths.get_mut(dest) {
            info.broken = true;
        }
    }

    /// Reset the timeout for a path (called when we receive traffic).
    pub fn reset_timeout(&mut self, key: &PublicKey) {
        if let Some(info) = self.paths.get_mut(key) {
            if !info.broken {
                info.req_time = Instant::now();
            }
        }
    }

    /// Remove expired paths.
    pub fn cleanup_expired(&mut self) {
        let timeout = self.config.path_timeout;
        self.paths
            .retain(|_, info| info.req_time.elapsed() < timeout);
        self.rumors
            .retain(|_, rumor| rumor.send_time.elapsed() < timeout);
    }

    /// Start a rumor-based lookup for a destination.
    pub fn start_rumor(&mut self, _dest: PublicKey, xform: PublicKey) {
        if self.rumor_due(&xform) {
            self.record_rumor(xform);
        }
    }

    /// Cache traffic for a rumored destination.
    pub fn cache_rumor_traffic(&mut self, xform: PublicKey, traffic: Box<Traffic>) {
        let rumor = self.rumors.entry(xform).or_default();
        rumor.traffic = Some(traffic);
    }

    /// Take cached traffic from a path.
    pub fn take_cached_traffic(&mut self, dest: &PublicKey) -> Option<Box<Traffic>> {
        self.paths
            .get_mut(dest)
            .and_then(|info| info.traffic.take())
    }
}

impl std::fmt::Debug for Pathfinder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pathfinder")
            .field("known_paths", &self.paths.len())
            .field("active_rumors", &self.rumors.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pathfinder_creation() {
        let config = RouterConfig::default();
        let pf = Pathfinder::new(config);
        assert!(pf.paths.is_empty());
        assert!(pf.rumors.is_empty());
    }

    #[test]
    fn test_should_send_lookup() {
        let config = RouterConfig::default();
        let pf = Pathfinder::new(config);
        let dest = PublicKey::from([1u8; 32]);

        // Should send lookup for unknown destination
        let xform = dest;
        assert!(pf.should_send_lookup_for(&dest, &xform));
    }

    #[test]
    fn test_path_broken() {
        let config = RouterConfig {
            path_timeout: std::time::Duration::from_secs(60),
            ..Default::default()
        };

        let mut pf = Pathfinder::new(config);
        let dest = PublicKey::from([1u8; 32]);

        // Add a path
        pf.paths.insert(dest, PathInfo::new(vec![1, 2, 3], 100));
        assert!(!pf.paths.get(&dest).unwrap().broken);

        // Mark it broken
        pf.mark_broken(&dest);
        assert!(pf.paths.get(&dest).unwrap().broken);
    }
}
