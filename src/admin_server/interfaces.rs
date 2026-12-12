//! Local interface snapshots.

use super::{AdminContext, AdminServer, MulticastInterfaceState, body};
use crate::admin::responses::{GetMulticastInterfacesResponse, GetTUNResponse, MulticastInterface};

pub(super) fn register(server: &AdminServer) {
    server.add_handler("getTUN", "Show TUN interface status", vec![], |_, ctx| {
        body(GetTUNResponse {
            enabled: ctx.tun_enabled,
            name: ctx.tun_name.clone().unwrap_or_default(),
            mtu: ctx.tun_mtu.unwrap_or_default(),
        })
    });
    server.add_multicast_handler(|ctx| ctx.multicast_interfaces.read().clone());
}

impl AdminServer {
    /// Register the source of getMulticastInterfaces, replacing the default
    /// handler that reads snapshots provided by set_multicast_interfaces.
    pub fn add_multicast_handler(
        &self,
        current: impl Fn(&AdminContext) -> Vec<MulticastInterfaceState> + Send + Sync + 'static,
    ) {
        self.add_handler(
            "getMulticastInterfaces",
            "Show which interfaces multicast is enabled on",
            vec![],
            move |_, ctx| {
                let mut snapshot = current(ctx);
                snapshot.sort_by(|a, b| a.name.cmp(&b.name));
                let interfaces = snapshot
                    .into_iter()
                    .map(|state| MulticastInterface {
                        name: state.name,
                        address: state.address,
                        beacon: state.beacon,
                        listen: state.listen,
                        password: state.password,
                    })
                    .collect();
                body(GetMulticastInterfacesResponse { interfaces })
            },
        );
    }
}
