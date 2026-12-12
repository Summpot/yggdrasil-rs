//! Listener lifetime and beacon scheduling, separate from interface discovery.

use super::{ListenerFactory, Multicast, MulticastAdvertisement, MulticastInterface};
use std::{
    collections::HashMap,
    net::SocketAddrV6,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::net::UdpSocket;
use tracing::{debug, trace, warn};

pub(super) struct ListenerInfo {
    bound: SocketAddrV6,
    last_attempt: Instant,
    interval: Duration,
}

impl ListenerInfo {
    fn advertised(&mut self, now: Instant) {
        self.last_attempt = now;
        self.interval = (self.interval + Duration::from_secs(1)).min(Duration::from_secs(15));
    }
}

impl Multicast {
    pub(super) async fn announce_loop(
        self: Arc<Self>,
        socket: Arc<UdpSocket>,
        group_addr: SocketAddrV6,
    ) {
        use rand::Rng;

        while self.is_running() {
            self.update_interfaces();
            let interfaces = self.interfaces();
            let factory = self.listener_factory.read().clone();
            self.retire_listeners(&interfaces, factory.as_deref()).await;
            for interface in interfaces.into_values().filter(|i| i.beacon) {
                let Some(bound) = self.due_listener(&interface, factory.as_deref()).await else {
                    continue;
                };
                let adv =
                    MulticastAdvertisement::new(&self.public_key, bound.port(), interface.hash);
                let dest =
                    SocketAddrV6::new(*group_addr.ip(), group_addr.port(), 0, interface.index);
                match socket.send_to(&adv.to_bytes(), dest).await {
                    Ok(_) => trace!(name = %interface.name, %bound, "Sent multicast beacon"),
                    Err(e) => {
                        trace!(name = %interface.name, error = %e, "Failed to send multicast beacon")
                    }
                }
                if let Some(listener) = self.listeners.write().get_mut(&interface.name) {
                    listener.advertised(Instant::now());
                }
            }
            let delay = Duration::from_millis(1000 + rand::rng().random_range(0..1048));
            tokio::time::sleep(delay).await;
        }
    }

    async fn retire_listeners(
        &self,
        interfaces: &HashMap<String, MulticastInterface>,
        factory: Option<&dyn ListenerFactory>,
    ) {
        let mut stale = Vec::new();
        self.listeners.write().retain(|name, listener| {
            let keep = interfaces.get(name).is_some_and(|iface| {
                iface.beacon
                    && iface.index == listener.bound.scope_id()
                    && iface.addrs.contains(listener.bound.ip())
            });
            if !keep {
                stale.push(name.clone());
            }
            keep
        });
        // The factory stops by interface name. Complete the stop before
        // installing a new listener under that name, with no lock held.
        if let Some(factory) = factory {
            for name in stale {
                debug!(%name, "Stopping multicast listener on changed interface");
                factory.stop_listener(&name).await;
            }
        }
    }

    async fn due_listener(
        &self,
        iface: &MulticastInterface,
        factory: Option<&dyn ListenerFactory>,
    ) -> Option<SocketAddrV6> {
        if let Some(listener) = self.listeners.read().get(&iface.name) {
            return (listener.last_attempt.elapsed() >= listener.interval)
                .then_some(listener.bound);
        }
        let factory = factory?;
        let mut bound = SocketAddrV6::new(*iface.addrs.first()?, iface.port, 0, iface.index);
        let port = match factory
            .listen(bound, &iface.name, &iface.password, iface.priority)
            .await
        {
            Ok(port) => port,
            Err(e) => {
                warn!(name = %iface.name, error = %e, "Failed to start TLS listener");
                return None;
            }
        };
        bound.set_port(port);
        debug!(name = %iface.name, %bound, "Started TLS listener");
        self.listeners.write().insert(
            iface.name.clone(),
            ListenerInfo {
                bound,
                last_attempt: Instant::now(),
                interval: Duration::from_secs(1),
            },
        );
        Some(bound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MulticastConfig;
    use async_trait::async_trait;
    use parking_lot::Mutex;
    use yggdrasil_types::PublicKey;

    #[derive(Default)]
    struct Factory(Mutex<Vec<String>>);

    #[async_trait]
    impl ListenerFactory for Factory {
        async fn listen(
            &self,
            addr: SocketAddrV6,
            name: &str,
            password: &[u8],
            priority: u8,
        ) -> Result<u16, Box<dyn std::error::Error + Send + Sync>> {
            assert_eq!(password, b"pw");
            assert_eq!(priority, 7);
            self.0.lock().push(format!("bind {name} {addr}"));
            Ok(9876)
        }
        async fn stop_listener(&self, name: &str) {
            tokio::task::yield_now().await;
            self.0.lock().push(format!("stop {name}"));
        }
    }

    #[test]
    fn listener_changes_and_backoff() {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let (mc, _) = Multicast::new(PublicKey::default(), MulticastConfig::default());
                let factory = Factory::default();
                let mut iface = MulticastInterface {
                    name: "net0".into(),
                    index: 5,
                    addrs: vec!["fe80::1".parse().unwrap()],
                    beacon: true,
                    listen: false,
                    port: 0,
                    priority: 7,
                    password: b"pw".to_vec(),
                    hash: vec![],
                };
                assert!(mc.due_listener(&iface, None).await.is_none());
                let bound = mc.due_listener(&iface, Some(&factory)).await.unwrap();
                assert_eq!(bound.port(), 9876);
                {
                    let mut listeners = mc.listeners.write();
                    let listener = listeners.get_mut("net0").unwrap();
                    listener.advertised(Instant::now());
                    assert_eq!(listener.interval, Duration::from_secs(2));
                    for _ in 0..20 {
                        listener.advertised(Instant::now());
                    }
                    assert_eq!(listener.interval, Duration::from_secs(15));
                }
                assert!(mc.due_listener(&iface, Some(&factory)).await.is_none());
                iface.addrs[0] = "fe80::2".parse().unwrap();
                let changed = HashMap::from([(iface.name.clone(), iface.clone())]);
                mc.retire_listeners(&changed, Some(&factory)).await;
                mc.due_listener(&iface, Some(&factory)).await.unwrap();
                mc.retire_listeners(&changed, Some(&factory)).await;
                mc.retire_listeners(&HashMap::new(), Some(&factory)).await;
                assert_eq!(
                    *factory.0.lock(),
                    [
                        "bind net0 [fe80::1%5]:0",
                        "stop net0",
                        "bind net0 [fe80::2%5]:0",
                        "stop net0"
                    ]
                );
            });
    }
}
