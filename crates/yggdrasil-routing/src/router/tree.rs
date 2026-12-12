//! Tree coordinates and greedy forwarding. Only complete ancestry provides
//! coordinates, even though diagnostics can still show a partial walk.
use std::collections::HashSet;

use yggdrasil_types::{PeerPort, PublicKey};

use super::Router;
use crate::peer::PeerInfo;

fn distance(left: &[PeerPort], right: &[PeerPort]) -> u64 {
    let shared = left.iter().zip(right).take_while(|(a, b)| a == b).count();
    (left.len() + right.len() - 2 * shared) as u64
}

struct Candidate<'a> {
    link: &'a PeerInfo,
    distance: u64,
}

impl Candidate<'_> {
    fn rank(&self) -> (u64, u64, u64, u64) {
        let cost = self.link.cost();
        (
            cost.saturating_mul(self.distance),
            self.distance,
            cost,
            self.link.order,
        )
    }

    fn improves(&self, best: &Self) -> bool {
        if self.link.key == best.link.key {
            self.link.priority < best.link.priority
        } else {
            self.rank() < best.rank()
        }
    }
}

impl Router {
    /// Visit each known child edge once from destination to root. Missing
    /// entries and cycles have no root. The root's own port is never an edge.
    pub(super) fn walk_to_root(
        &self,
        mut key: PublicKey,
        mut visit: impl FnMut(PublicKey, PeerPort),
    ) -> Option<PublicKey> {
        let mut seen = HashSet::new();
        loop {
            let info = self.infos.get(&key)?;
            if info.parent == key {
                return Some(key);
            }
            if !seen.insert(key) {
                return None;
            }
            visit(key, info.sig_res.port);
            key = info.parent;
        }
    }

    /// Report known ancestry root first, including partial chains.
    pub fn get_ancestry(&self, key: &PublicKey) -> Vec<PublicKey> {
        let mut ancestry = Vec::new();
        let root = self.walk_to_root(*key, |child, _| ancestry.push(child));
        ancestry.extend(root);
        ancestry.reverse();
        ancestry
    }

    /// Reuse the port buffer across all candidate peers in a lookup.
    fn coordinates(&self, key: PublicKey, ports: &mut Vec<PeerPort>) -> Option<PublicKey> {
        ports.clear();
        let root = self.walk_to_root(key, |_, port| ports.push(port))?;
        ports.reverse();
        Some(root)
    }

    /// Get the root and path for a destination.
    ///
    /// A failed walk (loop or incomplete ancestry) returns (dest, empty path),
    /// matching ironwood. Coordinates from a failed walk are not comparable.
    pub fn get_root_and_path(&self, dest: &PublicKey) -> (PublicKey, Vec<PeerPort>) {
        let mut ports = Vec::new();
        match self.coordinates(*dest, &mut ports) {
            Some(root) => (root, ports),
            None => (*dest, Vec::new()),
        }
    }

    /// Get a cloned path for the destination if known.
    pub fn get_path(&self, dest: &PublicKey) -> Option<Vec<PeerPort>> {
        self.infos
            .contains_key(dest)
            .then(|| self.get_root_and_path(dest).1)
    }

    /// Lookup the next hop for a traffic packet.
    pub fn lookup(&self, path: &[PeerPort], watermark: &mut u64) -> Option<(PublicKey, PeerPort)> {
        let mut ports = Vec::new();
        let root = self.coordinates(self.public_key, &mut ports)?;
        let here = distance(path, &ports);
        if here >= *watermark {
            return None;
        }
        *watermark = here;

        // First require strictly shorter distance in the same tree. Preserve
        // link iteration order when comparing priority within one peer.
        let mut best: Option<Candidate> = None;
        for (&key, links) in self.peers.iter() {
            if self.coordinates(key, &mut ports) != Some(root) {
                continue;
            }
            let distance = distance(path, &ports);
            if distance >= here {
                continue;
            }
            for link in links.values() {
                let candidate = Candidate { link, distance };
                if best.as_ref().is_none_or(|b| candidate.improves(b)) {
                    best = Some(candidate);
                }
            }
        }
        best.map(|b| (b.link.key, b.link.port))
    }
}
