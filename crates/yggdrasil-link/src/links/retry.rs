//! Configured retry loops are owned by the URI entry. Keep separate source
//! interfaces eligible for dialing, with one attempt loop per source.
use std::sync::{Arc, Weak};
use std::time::Duration;

use tokio::task::{Id, JoinHandle};
use tokio::time::sleep;
use tracing::{debug, warn};

use super::admission::background_setup;
use super::{LinkState, LinkType, Links, PeerUri};
use crate::link::endpoint_for_log;
use crate::{HandshakeError, LinkError};

const INITIAL_BACKOFF: Duration = Duration::from_secs(2);

pub(super) struct Retry(JoinHandle<()>);

impl Drop for Retry {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl LinkState {
    pub(super) fn owns_retry(&self, id: Id) -> bool {
        self.retries.values().any(|task| task.0.id() == id)
    }
}

impl Links {
    /// Keep retrying a configured peer with exponential backoff.
    pub fn spawn_persistent_peer(self: &Arc<Self>, uri: String, sintf: String) {
        let endpoint = match PeerUri::parse(uri.as_str()) {
            Ok(endpoint) => endpoint,
            Err(error) => {
                warn!(uri = %endpoint_for_log(&uri), %error, "Invalid persistent peer URI");
                return;
            }
        };
        let mut map = self.links.write();
        let state = map
            .entry(uri)
            .or_insert_with(|| LinkState::new(LinkType::Persistent, endpoint.url.scheme()));
        if state
            .retries
            .get(&sintf)
            .is_some_and(|task| !task.0.is_finished())
        {
            return;
        }
        let task = tokio::spawn(retry(Arc::downgrade(self), endpoint, sintf.clone()));
        state.retries.insert(sintf, Retry(task));
    }

    /// Remove an active peer and its configured retries. The existing admin
    /// API identifies a peer by its original URI and requires an active link.
    pub fn remove_peer(&self, uri: &str) -> bool {
        let mut links = self.links.write();
        if !links.get(uri).is_some_and(|state| state.conn.is_some()) {
            return false;
        }
        links.remove(uri);
        true
    }
}

async fn retry(owner: Weak<Links>, endpoint: PeerUri, sintf: String) {
    let id = tokio::task::id();
    let mut backoff = INITIAL_BACKOFF;
    let uri = &endpoint.raw;
    loop {
        let Some(links) = owner.upgrade() else { return };
        let Ok(admission) = links.task_admission() else {
            return;
        };
        let state = {
            let map = links.links.read();
            let Some(state) = map.get(uri).filter(|s| s.owns_retry(id)) else {
                return;
            };
            state
                .conn
                .as_ref()
                .map(|c| (c.info.remote_key, c.info.peer_port, c.metrics.is_alive()))
        };
        if let Some((key, port, live)) = state {
            if live {
                backoff = INITIAL_BACKOFF;
                drop(links);
                sleep(Duration::from_secs(1)).await;
                continue;
            }
            // A standalone consumer might not drain disconnect events.
            links.cleanup_connection(&key, port, None);
        }
        drop(links);
        let attempt = admission.dial(&endpoint, &sintf, LinkType::Persistent, Some(id));
        match background_setup(attempt).await {
            Ok(_) => {
                backoff = INITIAL_BACKOFF;
            }
            Err(LinkError::Protocol(message))
                if message == HandshakeError::ConnectionToSelf.to_string() =>
            {
                warn!(uri = %endpoint_for_log(uri), "Persistent peer is this node, not retrying");
                return;
            }
            Err(error) => {
                {
                    let Some(links) = owner.upgrade() else { return };
                    let mut map = links.links.write();
                    let Some(state) = map.get_mut(uri).filter(|s| s.owns_retry(id)) else {
                        return;
                    };
                    if state.conn.is_none() {
                        state.record_error(Some(error.to_string()));
                    }
                }
                debug!(uri = %endpoint_for_log(uri), %error, "Persistent peer connect failed");
                sleep(backoff).await;
                backoff = backoff.saturating_mul(2).min(endpoint.options.max_backoff);
            }
        }
    }
}
