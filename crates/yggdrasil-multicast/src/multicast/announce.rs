//! One announcement task owns its TLS listeners until they are retired.

use super::{ListenerFactory, Multicast, MulticastAdvertisement, MulticastInterface};
use std::{
    collections::HashMap,
    net::SocketAddrV6,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{net::UdpSocket, sync::oneshot};
use tracing::{debug, trace, warn};

#[derive(Default)]
struct Listeners {
    active: HashMap<String, ListenerInfo>,
}

struct ListenerInfo {
    factory: Arc<dyn ListenerFactory>,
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
        mut stop: oneshot::Receiver<()>,
    ) {
        use rand::Rng;

        // A factory stops by interface name. Never let delayed retirement
        // from a previous run close a socket that the next one just bound.
        let _turn = self.announcing.lock().await;
        let mut listeners = Listeners::default();
        loop {
            let interfaces = self.interfaces();
            let factory = self.listener_factory.read().clone();
            listeners.retire_stale(&interfaces, factory.as_ref()).await;
            let announce = async {
                for interface in interfaces.into_values().filter(|i| i.beacon) {
                    let Some(bound) = listeners.due(&interface, factory.as_ref()).await else {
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
                    if let Some(listener) = listeners.active.get_mut(&interface.name) {
                        listener.advertised(Instant::now());
                    }
                }
                let delay = Duration::from_millis(1000 + rand::rng().random_range(0..1048));
                tokio::time::sleep(delay).await;
            };
            tokio::select! {
                biased;
                _ = &mut stop => break,
                _ = announce => {}
            }
        }
        for (name, listener) in listeners.active {
            listener.factory.stop_listener(&name).await;
        }
    }
}

impl Listeners {
    async fn retire_stale(
        &mut self,
        interfaces: &HashMap<String, MulticastInterface>,
        factory: Option<&Arc<dyn ListenerFactory>>,
    ) {
        let mut stale = Vec::new();
        self.active.retain(|name, listener| {
            let keep = interfaces.get(name).is_some_and(|iface| {
                iface.beacon
                    && iface.index == listener.bound.scope_id()
                    && iface.addrs.contains(listener.bound.ip())
                    && factory.is_some_and(|f| Arc::ptr_eq(f, &listener.factory))
            });
            if !keep {
                stale.push((name.clone(), Arc::clone(&listener.factory)));
            }
            keep
        });
        for (name, owner) in stale {
            debug!(%name, "Stopping multicast listener on changed interface");
            owner.stop_listener(&name).await;
        }
    }

    async fn due(
        &mut self,
        iface: &MulticastInterface,
        factory: Option<&Arc<dyn ListenerFactory>>,
    ) -> Option<SocketAddrV6> {
        if let Some(listener) = self.active.get(&iface.name) {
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
        self.active.insert(
            iface.name.clone(),
            ListenerInfo {
                factory: Arc::clone(factory),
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

    fn interface() -> MulticastInterface {
        MulticastInterface {
            name: "net0".into(),
            index: 5,
            addrs: vec!["fe80::1".parse().unwrap()],
            beacon: true,
            listen: false,
            port: 0,
            priority: 7,
            password: b"pw".to_vec(),
            hash: vec![],
        }
    }

    #[tokio::test]
    async fn listener_changes_and_backoff() {
        let mut listeners = Listeners::default();
        let original = Arc::new(Factory::default());
        let factory: Arc<dyn ListenerFactory> = original.clone();
        let mut iface = interface();
        assert!(listeners.due(&iface, None).await.is_none());
        let bound = listeners.due(&iface, Some(&factory)).await.unwrap();
        assert_eq!(bound.port(), 9876);
        {
            let listener = listeners.active.get_mut("net0").unwrap();
            listener.advertised(Instant::now());
            assert_eq!(listener.interval, Duration::from_secs(2));
            for _ in 0..20 {
                listener.advertised(Instant::now());
            }
            assert_eq!(listener.interval, Duration::from_secs(15));
        }
        assert!(listeners.due(&iface, Some(&factory)).await.is_none());
        iface.addrs[0] = "fe80::2".parse().unwrap();
        let changed = HashMap::from([(iface.name.clone(), iface.clone())]);
        listeners.retire_stale(&changed, Some(&factory)).await;
        listeners.due(&iface, Some(&factory)).await.unwrap();
        listeners.retire_stale(&changed, Some(&factory)).await;
        listeners
            .retire_stale(&HashMap::new(), Some(&factory))
            .await;
        assert_eq!(
            *original.0.lock(),
            [
                "bind net0 [fe80::1%5]:0",
                "stop net0",
                "bind net0 [fe80::2%5]:0",
                "stop net0"
            ]
        );
    }

    #[tokio::test]
    async fn replacement_retires_each_listener_with_its_own_factory() {
        let mut listeners = Listeners::default();
        let iface = interface();
        let interfaces = HashMap::from([(iface.name.clone(), iface.clone())]);
        let first = Arc::new(Factory::default());
        let owner: Arc<dyn ListenerFactory> = first.clone();
        let next = Arc::new(Factory::default());
        let replacement: Arc<dyn ListenerFactory> = next.clone();
        listeners.due(&iface, Some(&owner)).await.unwrap();
        listeners
            .retire_stale(&interfaces, Some(&replacement))
            .await;
        listeners.due(&iface, Some(&replacement)).await.unwrap();
        assert_eq!(*first.0.lock(), ["bind net0 [fe80::1%5]:0", "stop net0"]);
        assert_eq!(*next.0.lock(), ["bind net0 [fe80::1%5]:0"]);
    }

    #[tokio::test]
    async fn restart_waits_for_the_old_factory_to_release_the_name() {
        let (mc, _) = Multicast::new(PublicKey::default(), MulticastConfig::default());
        let mc = Arc::new(mc);
        let factory = Arc::new(Factory::default());
        mc.set_listener_factory(factory.clone());
        let mut iface = interface();
        iface.index = 0;
        mc.interfaces.write().insert(iface.name.clone(), iface);

        // Deliver our beacons to a private loopback socket.
        let socket = Arc::new(UdpSocket::bind("[::1]:0").await.unwrap());
        let std::net::SocketAddr::V6(addr) = socket.local_addr().unwrap() else {
            unreachable!();
        };
        let start = || {
            let (stop, shutdown) = oneshot::channel();
            let task = tokio::spawn(mc.clone().announce_loop(socket.clone(), addr, shutdown));
            (stop, task)
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            let (stop, first) = start();
            socket.recv(&mut [0; 128]).await.unwrap();
            stop.send(()).unwrap();
            let (stop, second) = start();
            socket.recv(&mut [0; 128]).await.unwrap();
            stop.send(()).unwrap();
            first.await.unwrap();
            second.await.unwrap();
        })
        .await
        .unwrap();
        assert_eq!(
            *factory.0.lock(),
            [
                "bind net0 [fe80::1]:0",
                "stop net0",
                "bind net0 [fe80::1]:0",
                "stop net0"
            ]
        );
    }
}
