//! Validate, install and propagate signed tree entries.
use yggdrasil_types::PublicKey;
use yggdrasil_wire::{RouterAnnounce, RouterSigRes};

use super::Router;
use crate::types::RouterInfo;

/// A higher sequence wins. Ties prefer the smaller parent, then nonce.
/// Port and relay identity are not tie-breakers.
fn preferred(new: &RouterAnnounce, old: &RouterInfo) -> bool {
    let candidate = &new.sig_res.req;
    let current = &old.sig_res.req;
    if candidate.seq != current.seq {
        candidate.seq > current.seq
    } else if new.parent != old.parent {
        new.parent.less(&old.parent)
    } else {
        candidate.nonce < current.nonce
    }
}

impl Router {
    /// Handle a router announcement.
    pub fn handle_announce(&mut self, from_key: &PublicKey, ann: &RouterAnnounce) -> bool {
        self.install_announcement(Some(from_key), ann)
    }

    /// Become the root of the tree.
    pub fn become_root(&mut self) -> bool {
        let res = RouterSigRes::signed(self.new_sig_req(), 0, &self.public_key, &self.private_key);
        self.install_announcement(
            None,
            &RouterAnnounce {
                key: self.public_key,
                parent: self.public_key,
                sig: res.psig,
                sig_res: res,
            },
        )
    }

    pub(super) fn use_response(&mut self, peer_key: &PublicKey, res: &RouterSigRes) -> bool {
        self.install_announcement(
            None,
            &RouterAnnounce {
                key: self.public_key,
                parent: *peer_key,
                sig: self
                    .private_key
                    .sign(&res.bytes_for_sig(&self.public_key, peer_key)),
                sig_res: res.clone(),
            },
        )
    }

    /// Local transitions have already selected a parent. Only relayed updates
    /// compete with the installed entry, but all updates need both signatures.
    fn install_announcement(&mut self, from: Option<&PublicKey>, ann: &RouterAnnounce) -> bool {
        if !ann.check() {
            return false;
        }
        if from.is_some()
            && self
                .infos
                .get(&ann.key)
                .is_some_and(|old| !preferred(ann, old))
        {
            return false;
        }

        self.infos.insert(
            ann.key,
            RouterInfo {
                parent: ann.parent,
                sig_res: ann.sig_res.clone(),
                sig: ann.sig,
            },
        );
        for (peer, state) in &mut self.controls {
            if Some(peer) == from || *peer == ann.key {
                state.pending.remove(&ann.key);
            } else {
                state.pending.insert(ann.key);
            }
        }
        true
    }

    /// Collect router announcements that have not yet been sent to peers.
    /// Marks them as sent so repeated calls only emit new information.
    pub fn collect_announcements(&mut self) -> Vec<(PublicKey, RouterAnnounce)> {
        let mut out = Vec::new();

        for (&peer, state) in &mut self.controls {
            if state.pending.is_empty() {
                continue;
            }
            // Release the potentially large initial snapshot after dispatch.
            // A superseded entry is represented only by its key.
            for key in std::mem::take(&mut state.pending) {
                if let Some(info) = self.infos.get(&key) {
                    out.push((peer, info.get_announce(key)));
                }
            }
        }

        out
    }
}
