//! TUN adapter implementation.

use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;

use net_route::{Handle as RouteHandle, Route};
use thiserror::Error;
use tokio::sync::{Mutex, watch};
use tun_rs::{AsyncDevice, DeviceBuilder};
use yggdrasil_address::{Address, NETWORK_PREFIX, Subnet};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux::delete_route;

/// TUN adapter errors.
#[derive(Debug, Error)]
pub enum TunError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TUN device error: {0}")]
    Device(String),
    #[error("not started")]
    NotStarted,
    #[error("already started")]
    AlreadyStarted,
}

/// TUN adapter configuration.
#[derive(Debug, Clone)]
pub struct TunConfig {
    /// Interface name (or "auto" for automatic).
    pub name: String,
    /// MTU size.
    pub mtu: u16,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            name: "auto".to_string(),
            mtu: 65535,
        }
    }
}

const ROUTE_METRIC: u32 = 256;

fn global_route(if_index: u32) -> Route {
    let (network, bits) = NETWORK_PREFIX;
    let route = Route::new(IpAddr::V6(network), bits).with_ifindex(if_index);
    // Match the kernel's default metric for on-link routes.
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    let route = route.with_metric(ROUTE_METRIC);
    route
}

/// Publish the device, its owned route (if any) and the I/O cancellation
/// signal as one generation. A new start cannot inherit an old shutdown.
struct Active<D> {
    device: Arc<D>,
    route: Option<Route>,
    closing: watch::Sender<()>,
}

impl<D> Active<D> {
    fn new(device: D, route: Option<Route>) -> Self {
        Self {
            device: Arc::new(device),
            route,
            closing: watch::channel(()).0,
        }
    }
}

async fn transfer<D, T>(
    state: &Mutex<Option<Active<D>>>,
    operation: impl AsyncFnOnce(&D) -> io::Result<T>,
) -> Result<T, TunError> {
    let (device, mut closed) = {
        let state = state.lock().await;
        let active = state.as_ref().ok_or(TunError::NotStarted)?;
        (Arc::clone(&active.device), active.closing.subscribe())
    };
    // Never wait for a packet while holding the lifecycle lock. Stop drops
    // the sender, including when a new device replaces this one immediately.
    tokio::select! {
        biased;
        _ = closed.changed() => Err(TunError::NotStarted),
        result = operation(&device) => Ok(result?),
    }
}

fn installed_route(route: Route, result: io::Result<()>) -> Result<Option<Route>, TunError> {
    let dest = format!("{}/{}", route.destination, route.prefix);
    let if_index = route.ifindex;
    match result {
        Ok(()) => {
            tracing::info!(%dest, if_index, metric = ROUTE_METRIC, "Added global Yggdrasil route via TUN");
            Ok(Some(route))
        }
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            tracing::debug!(%dest, if_index, "Global Yggdrasil route already exists");
            Ok(None)
        }
        Err(error) => Err(TunError::Device(format!(
            "failed to add global Yggdrasil route: {error}"
        ))),
    }
}

#[cfg(not(target_os = "linux"))]
async fn delete_route(route: &Route) -> io::Result<()> {
    RouteHandle::new()?.delete(route).await
}

async fn remove_route(route: &Route) {
    if let Err(error) = delete_route(route).await {
        tracing::warn!(%error, dest = %format_args!("{}/{}", route.destination, route.prefix), "Failed to remove global Yggdrasil route");
    }
}

/// TUN adapter for the Yggdrasil network.
pub struct TunAdapter {
    config: TunConfig,
    address: Address,
    subnet: Subnet,
    active: Mutex<Option<Active<AsyncDevice>>>,
}

impl TunAdapter {
    /// Create a new TUN adapter.
    pub fn new(address: Address, subnet: Subnet, config: TunConfig) -> Self {
        Self {
            config,
            address,
            subnet,
            active: Mutex::new(None),
        }
    }

    /// Start the TUN adapter.
    pub async fn start(&self) -> Result<(), TunError> {
        let mut active = self.active.lock().await;
        if active.is_some() {
            return Err(TunError::AlreadyStarted);
        }

        #[cfg(windows)]
        let driver = crate::wintun_dll::ensure_wintun_dll()?;

        // Convert our Address to Ipv6Addr
        let addr_bytes = self.address.as_bytes();
        let ipv6_addr = Ipv6Addr::from(*addr_bytes);

        // Build the TUN device
        let mut builder = DeviceBuilder::new();

        // Set interface name if not "auto"
        if self.config.name != "auto" {
            builder = builder.name(&self.config.name);
        } else {
            // Use a default name based on platform
            #[cfg(windows)]
            {
                builder = builder.name("Yggdrasil");
            }
            #[cfg(not(windows))]
            {
                builder = builder.name("ygg0");
            }
        }

        // Configure IPv6 address - /128 for the node address
        builder = builder.ipv6(ipv6_addr, 128u8);

        builder = builder.ipv6(self.subnet.network(), Subnet::PREFIX_LEN);

        // Set MTU
        builder = builder.mtu(self.config.mtu);

        // Platform-specific configurations
        #[cfg(windows)]
        {
            builder = builder.with(|opt| {
                opt.wintun_file(driver.path.clone())
                    .ring_capacity(8 * 1024 * 1024); // 8MB ring buffer
            });
        }

        let device = builder
            .build_async()
            .map_err(|e| TunError::Device(e.to_string()))?;

        #[cfg(windows)]
        drop(driver);

        let if_name = device.name().map_err(TunError::Io)?;
        let if_index = device.if_index().map_err(TunError::Io)?;

        let route = global_route(if_index);
        let route_handle = RouteHandle::new().map_err(|e| {
            TunError::Device(format!(
                "failed to initialize routing handle for TUN route: {}",
                e
            ))
        })?;

        let result = route_handle.add(&route).await;
        let owned = installed_route(route, result)?;
        *active = Some(Active::new(device, owned));

        tracing::info!(name = %if_name, address = %ipv6_addr, mtu = self.config.mtu, "TUN adapter started");

        Ok(())
    }

    /// Stop the TUN adapter.
    pub async fn stop(&self) -> Result<(), TunError> {
        let mut state = self.active.lock().await;
        let active = state.take().ok_or(TunError::NotStarted)?;
        drop(active.closing);
        if let Some(route) = &active.route {
            remove_route(route).await;
        }
        drop(active.device);
        tracing::info!("TUN adapter stopped");
        Ok(())
    }

    /// Send a packet through the TUN interface.
    pub async fn send(&self, data: &[u8]) -> Result<(), TunError> {
        transfer(&self.active, async |device| device.send(data).await).await?;
        Ok(())
    }

    /// Receive a packet from the TUN interface.
    pub async fn recv(&self, buf: &mut [u8]) -> Result<usize, TunError> {
        transfer(&self.active, async |device| device.recv(buf).await).await
    }

    /// Check if the adapter is running.
    pub async fn is_running(&self) -> bool {
        self.active.lock().await.is_some()
    }

    /// Get the TUN adapter configuration.
    pub fn config(&self) -> &TunConfig {
        &self.config
    }

    /// Get the IPv6 address.
    pub fn address(&self) -> &Address {
        &self.address
    }

    /// Get the subnet.
    pub fn subnet(&self) -> &Subnet {
        &self.subnet
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn global_route_is_on_link_and_covers_both_network_prefixes() {
        let route = global_route(17);
        assert_eq!(route.destination, "200::".parse::<IpAddr>().unwrap());
        assert_eq!(route.prefix, 7);
        assert_eq!(route.ifindex, Some(17));
        assert_eq!(route.gateway, None);
        #[cfg(any(target_os = "windows", target_os = "linux"))]
        assert_eq!(route.metric, Some(256));
    }

    #[test]
    fn only_a_route_added_by_this_device_is_owned() {
        let route = global_route(11);
        assert_eq!(
            installed_route(route.clone(), Ok(())).unwrap(),
            Some(route.clone())
        );
        assert_eq!(
            installed_route(route.clone(), Err(ErrorKind::AlreadyExists.into())).unwrap(),
            None
        );
        assert!(matches!(
            installed_route(route, Err(ErrorKind::PermissionDenied.into())),
            Err(TunError::Device(_))
        ));
    }

    #[tokio::test]
    async fn device_io_requires_a_running_adapter() {
        let adapter = TunAdapter::new(
            Address::from_bytes([0; 16]),
            Subnet::from_bytes([0; 8]),
            TunConfig::default(),
        );
        assert!(!adapter.is_running().await);
        assert!(matches!(
            adapter.recv(&mut [0; 16]).await,
            Err(TunError::NotStarted)
        ));
        assert!(matches!(
            adapter.send(&[1; 16]).await,
            Err(TunError::NotStarted)
        ));
        assert!(matches!(adapter.stop().await, Err(TunError::NotStarted)));
    }

    #[tokio::test]
    async fn pending_io_releases_the_lock_and_stays_cancelled_after_restart() {
        let state = Mutex::new(Some(Active::new(1, None)));
        let mut read = std::pin::pin!(transfer(&state, async |device| {
            assert_eq!(*device, 1);
            std::future::pending::<io::Result<usize>>().await
        }));
        tokio::select! {
            biased;
            _ = &mut read => panic!("the simulated read should still be pending"),
            _ = std::future::ready(()) => {}
        }
        *state.try_lock().expect("I/O held the lifecycle lock") = Some(Active::new(2, None));
        tokio::select! {
            biased;
            result = &mut read => assert!(matches!(result,Err(TunError::NotStarted))),
            _ = std::future::ready(()) => panic!("retired read was not cancelled"),
        }
        assert_eq!(
            transfer(&state, async |device| Ok(*device)).await.unwrap(),
            2
        );
        let result = transfer(&state, async |_| Err::<(), _>(ErrorKind::BrokenPipe.into())).await;
        assert!(
            matches!(result, Err(TunError::Io(error)) if error.kind() == ErrorKind::BrokenPipe)
        );
    }
}
