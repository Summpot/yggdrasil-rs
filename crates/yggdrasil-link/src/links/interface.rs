//! TCP connection setup for ordinary and source-bound peers.
use crate::LinkError;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::{TcpSocket, TcpStream};

pub(super) async fn dial_tcp_on(
    addr: SocketAddr,
    sintf: &str,
) -> Result<(TcpStream, SocketAddr, SocketAddr), LinkError> {
    let stream = if !source_interface_bind_needed(sintf) {
        tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr))
            .await
            .map_err(|_| LinkError::Timeout)?
            .map_err(LinkError::Io)?
    } else {
        // Retain the system connect timeout for a source-bound socket.
        bound_socket(addr, sintf)?.connect(addr).await?
    };
    let local_addr = stream.local_addr()?;
    let remote_addr = stream.peer_addr()?;
    Ok((stream, remote_addr, local_addr))
}

/// Apply InterfacePeers source-interface bind. No-op on Windows.
pub fn apply_source_interface(socket: &socket2::Socket, iface: &str) -> Result<(), LinkError> {
    if !source_interface_bind_needed(iface) {
        return Ok(());
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        socket
            .bind_device(Some(iface.as_bytes()))
            .map_err(LinkError::Io)?;
    }
    // Other Unix platforms carry zone information in the IPv6 scope ID.
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = socket;
    Ok(())
}

fn bound_socket(addr: SocketAddr, sintf: &str) -> Result<TcpSocket, LinkError> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))
        .map_err(LinkError::Io)?;
    apply_source_interface(&socket, sintf)?;
    socket.set_nonblocking(true)?;
    Ok(TcpSocket::from_std_stream(socket.into()))
}

/// Whether a source-interface bind should be applied.
pub fn source_interface_bind_needed(iface: &str) -> bool {
    !iface.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn source_interface_bind_hook_covers_unix_and_empty() {
        assert!(source_interface_bind_needed("eth0"));
        assert!(!source_interface_bind_needed(""));
        let domain = socket2::Domain::IPV4;
        let socket =
            socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))
                .unwrap();
        apply_source_interface(&socket, "").unwrap();
        #[cfg(unix)]
        {
            // Applying a bind on a dummy name must not panic; linux may return an IO error.
            let _ = apply_source_interface(&socket, "lo");
        }
        #[cfg(not(unix))]
        {
            apply_source_interface(&socket, "Ethernet").unwrap();
        }
    }
}
