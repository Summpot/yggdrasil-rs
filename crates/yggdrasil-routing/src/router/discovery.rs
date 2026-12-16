//! Path discovery decisions run under the caller's single mutable router
//! borrow. Network sends and signing a local snapshot happen after release.
use super::Router;
use yggdrasil_types::{PeerPort, PublicKey};
use yggdrasil_wire::{PathLookup, PathNotify, Traffic};

impl Router {
    /// Prepare a probe and keep its optional first packet for a signed reply.
    /// Throttled lookups leave any previous cached packet untouched.
    pub fn begin_path_lookup(
        &mut self,
        dest: PublicKey,
        traffic: Option<Traffic>,
    ) -> Option<PathLookup> {
        let xform = self.transform_key(&dest);
        if !self.should_send_lookup_for(&dest, &xform) {
            return None;
        }
        let from = self.get_path(&self.public_key).unwrap_or_default();
        self.mark_lookup_sent_for(dest, xform);
        if let Some(traffic) = traffic {
            self.cache_rumor_traffic(xform, traffic);
        }
        Some(PathLookup {
            source: self.public_key,
            dest,
            from,
        })
    }

    /// Retry delivery of the first queued packet after the tree and filters
    /// have converged. The maintenance pass must not refresh the rumor's
    /// timestamp, otherwise an unreachable destination would live forever.
    pub fn pending_path_lookups(&self) -> Vec<PathLookup> {
        self.lookups_matching(|key, traffic| {
            traffic.is_some_and(|t| self.should_send_lookup_for(&t.dest, key))
        })
    }

    pub(super) fn lookups_matching(
        &self,
        matches: impl Fn(&PublicKey, Option<&Traffic>) -> bool,
    ) -> Vec<PathLookup> {
        let mut from = None;
        self.pathfinder
            .rumors
            .iter()
            .filter_map(|(key, rumor)| {
                let traffic = rumor.traffic.as_deref();
                if !matches(key, traffic) {
                    return None;
                }
                let path =
                    from.get_or_insert_with(|| self.get_path(&self.public_key).unwrap_or_default());
                Some(PathLookup {
                    source: self.public_key,
                    dest: traffic.map_or(*key, |t| t.dest),
                    from: path.clone(),
                })
            })
            .collect()
    }

    /// Determine whether we should send a lookup for the given destination
    /// using the configured transform.
    pub fn should_send_lookup(&self, dest: &PublicKey) -> bool {
        let xform = self.transform_key(dest);
        self.pathfinder.should_send_lookup_for(dest, &xform)
    }

    /// Determine whether we should send a lookup for a pre-transformed key.
    pub fn should_send_lookup_for(&self, dest: &PublicKey, xform: &PublicKey) -> bool {
        self.pathfinder.should_send_lookup_for(dest, xform)
    }

    /// Record that we sent a lookup (throttling) for the given destination.
    pub fn mark_lookup_sent(&mut self, dest: PublicKey) {
        let xform = self.transform_key(&dest);
        self.pathfinder.mark_lookup_sent_for(dest, xform);
    }

    /// Record that we sent a lookup using a precomputed transform.
    pub fn mark_lookup_sent_for(&mut self, dest: PublicKey, xform: PublicKey) {
        self.pathfinder.mark_lookup_sent_for(dest, xform);
    }

    /// Cache traffic while waiting for a path lookup response.
    pub fn cache_rumor_traffic(&mut self, xform: PublicKey, traffic: Traffic) {
        self.pathfinder
            .cache_rumor_traffic(xform, Box::new(traffic));
    }

    /// Take cached traffic for a destination (if any).
    pub fn take_cached_traffic(&mut self, dest: &PublicKey) -> Option<Box<Traffic>> {
        self.pathfinder.take_cached_traffic(dest)
    }

    /// Handle a PathNotify destined for us, returning any buffered traffic
    /// that should now be forwarded.
    pub fn handle_path_notify(&mut self, notify: &PathNotify) -> Option<Box<Traffic>> {
        let blooms = &self.blooms;
        if self
            .pathfinder
            .handle_notify(notify, &self.public_key, |k| blooms.transform_key(k))
        {
            self.callbacks.path_notify(&notify.source);
            return self.pathfinder.take_cached_traffic(&notify.source);
        }

        None
    }

    /// Mark a path as broken in the pathfinder state.
    pub fn mark_path_broken(&mut self, dest: &PublicKey) {
        self.pathfinder.mark_broken(dest);
    }

    /// Retrieve a cached path discovered via the pathfinder (if any).
    pub fn get_pathfinder_path(&self, dest: &PublicKey) -> Option<Vec<PeerPort>> {
        self.pathfinder.get_path(dest).cloned()
    }

    /// Reset the path timeout for a destination when we see traffic from it.
    pub fn reset_path_timeout(&mut self, key: &PublicKey) {
        self.pathfinder.reset_timeout(key);
    }

    /// Known pathfinder paths: `(key, path, sequence)`.
    pub fn path_entries(&self) -> Vec<(PublicKey, Vec<PeerPort>, u64)> {
        self.pathfinder.list_paths()
    }

    /// Install a pathfinder path (admin/tests).
    pub fn install_path(&mut self, dest: PublicKey, path: Vec<PeerPort>, seq: u64) {
        self.pathfinder.install_path(dest, path, seq);
    }
}
