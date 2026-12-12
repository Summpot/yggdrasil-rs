//! Restrict Linux teardown to the on-link route installed for this TUN.
use std::io;

use futures::TryStreamExt;
use net_route::Route;
use netlink_packet_route::{
    AddressFamily,
    route::{RouteAttribute, RouteMessage, RoutePreference, RouteProtocol, RouteScope, RouteType},
};

fn still_owned(owned: &Route, candidate: &RouteMessage) -> bool {
    let header = &candidate.header;
    header.address_family == AddressFamily::Inet6
        && header.destination_prefix_length == owned.prefix
        && header.protocol == RouteProtocol::Static
        && header.scope == RouteScope::Universe
        && header.kind == RouteType::Unicast
        // A plain static route can acquire kernel cache metadata. Other
        // attributes (such as a gateway) can describe a replacement.
        && candidate.attributes.iter().all(|attr| match attr {
            RouteAttribute::Table(id) => *id == u32::from(owned.table),
            RouteAttribute::Destination(_)
            | RouteAttribute::Oif(_)
            | RouteAttribute::Priority(_)
            | RouteAttribute::Preference(RoutePreference::Medium)
            | RouteAttribute::CacheInfo(_) => true,
            _ => false,
        })
        && Route::from(candidate.clone()) == *owned
}

pub(super) async fn delete_route(owned: &Route) -> io::Result<()> {
    // net-route 0.4.6 on Linux deletes the first matching prefix and metric,
    // even in another table or on another device. Submit the matching
    // kernel message directly so deletion also specifies those fields.
    let (connection, handle, _) = rtnetlink::new_connection()?;
    let remove = async {
        let mut routes = handle.route().get(rtnetlink::IpVersion::V6).execute();
        while let Some(route) = routes.try_next().await? {
            if still_owned(owned, &route) {
                return handle.route().del(route).execute().await;
            }
        }
        Ok(())
    };
    tokio::select! {
        result = remove => result.map_err(io::Error::other),
        () = connection => Err(io::ErrorKind::BrokenPipe.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::super::global_route;
    use super::*;
    use netlink_packet_route::route::RouteAddress;

    #[test]
    fn a_matching_prefix_and_metric_do_not_identify_the_installed_route() {
        let owned = global_route(17);
        let mut route = RouteMessage::default();
        route.header.address_family = AddressFamily::Inet6;
        route.header.destination_prefix_length = 7;
        route.header.table = 254;
        route.header.protocol = RouteProtocol::Static;
        route.header.kind = RouteType::Unicast;
        route.attributes = vec![
            RouteAttribute::Destination(RouteAddress::Inet6("200::".parse().unwrap())),
            RouteAttribute::Oif(17),
            RouteAttribute::Priority(256),
        ];
        assert!(still_owned(&owned, &route));
        assert!(!still_owned(&global_route(18), &route));

        for attr in [
            RouteAttribute::Table(101),
            RouteAttribute::Gateway(RouteAddress::Inet6("fe80::1".parse().unwrap())),
            RouteAttribute::Preference(RoutePreference::High),
        ] {
            let mut replaced = route.clone();
            replaced.attributes.push(attr);
            assert!(!still_owned(&owned, &replaced));
        }
        route.attributes.push(RouteAttribute::Table(254));
        route
            .attributes
            .push(RouteAttribute::Preference(RoutePreference::Medium));
        assert!(still_owned(&owned, &route));
        route.header.protocol = RouteProtocol::Boot;
        assert!(!still_owned(&owned, &route));
    }
}
