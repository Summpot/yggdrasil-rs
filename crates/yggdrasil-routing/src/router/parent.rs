//! Spanning-tree parent selection and the one-tick grace period after loss.
use yggdrasil_types::PublicKey;

use super::Router;
use crate::peer::PeerInfo;

struct Parent {
    key: PublicKey,
    root: PublicKey,
    cost: u64,
}

impl Router {
    /// A parent must have a live link and reach a smaller root without
    /// traversing us. Include our own link when computing the total cost.
    fn parent_route(&self, key: PublicKey) -> Option<Parent> {
        let links = self.peers.get_by_key(&key)?;
        let mut depth = 1u64;
        let mut through_us = false;
        let root = self.walk_to_root(key, |child, _| {
            through_us |= child == self.public_key;
            depth += 1;
        })?;
        if through_us || !root.less(&self.public_key) {
            return None;
        }
        let cost = links
            .values()
            .map(PeerInfo::cost)
            .min()?
            .saturating_mul(depth);
        Some(Parent { key, root, cost })
    }

    fn select_parent(&self, current: PublicKey) -> PublicKey {
        let mut best = self.parent_route(current);
        for (&key, peer) in &self.controls {
            if key == current || peer.response.is_none() {
                continue;
            }
            let Some(route) = self.parent_route(key) else {
                continue;
            };
            // Keep the incumbent on the same tree. Cost only decides between
            // replacements once a better root or a failed link forces a change.
            if best.as_ref().is_none_or(|old| {
                route.root.less(&old.root)
                    || (route.root == old.root && old.key != current && route.cost < old.cost)
            }) {
                best = Some(route);
            }
        }
        best.map_or(self.public_key, |route| route.key)
    }

    pub(super) fn maintain_parent(&mut self) {
        let current = self
            .infos
            .get(&self.public_key)
            .map_or(self.public_key, |i| i.parent);
        let next = self.select_parent(current);
        if next == current && !self.root_due {
            return;
        }

        let changed = if next == self.public_key {
            if !self.root_due {
                // Allow one round for a new parent to reply after losing ours.
                self.root_due = true;
                return;
            }
            self.become_root()
        } else {
            let Some(res) = self.controls.get(&next).and_then(|p| p.response.clone()) else {
                return;
            };
            self.use_response(&next, &res)
        };
        if changed {
            self.root_due = false;
            self.send_requests();
        }
    }
}
