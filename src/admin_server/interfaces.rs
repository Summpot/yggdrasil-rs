//! Local interface snapshots.

use super::{AdminServer, body};
use crate::admin::responses::{GetMulticastInterfacesResponse, GetTUNResponse, MulticastInterface};

pub(super) fn register(server: &AdminServer) {
    server.add_handler("getTUN", "Show TUN interface status", vec![], |_, ctx| {
        body(GetTUNResponse {
            enabled: ctx.tun_enabled,
            name: ctx.tun_name.clone().unwrap_or_default(),
            mtu: ctx.tun_mtu.unwrap_or_default(),
        })
    });
    server.add_handler(
        "getMulticastInterfaces",
        "Show which interfaces multicast is enabled on",
        vec![],
        |_, ctx| {
            let mut snapshot = ctx.multicast_interfaces.read().clone();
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
