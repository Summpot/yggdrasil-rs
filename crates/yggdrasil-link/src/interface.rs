//! Source interface policy shared by TCP (including proxies) and QUIC.
use crate::LinkError;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::{TcpSocket, TcpStream};

pub(crate) async fn dial_tcp_on(
    addr: SocketAddr,
    sintf: &str,
) -> Result<(TcpStream, SocketAddr, SocketAddr), LinkError> {
    let stream = if source_interface_bind_needed(sintf) {
        // Direct source-bound peers use the system connect timeout.
        open_tcp(addr, sintf).await?
    } else {
        connect_with_timeout(addr, sintf).await?
    };
    let local_addr = stream.local_addr()?;
    let remote_addr = stream.peer_addr()?;
    Ok((stream, remote_addr, local_addr))
}

// Preserve the five-second TCP deadline for ordinary peers and all proxies.
pub(crate) async fn connect_with_timeout(
    addr: SocketAddr,
    iface: &str,
) -> Result<TcpStream, LinkError> {
    tokio::time::timeout(Duration::from_secs(5), open_tcp(addr, iface))
        .await
        .map_err(|_| LinkError::Timeout)?
}

async fn open_tcp(addr: SocketAddr, iface: &str) -> Result<TcpStream, LinkError> {
    if source_interface_bind_needed(iface) {
        Ok(bound_socket(addr, iface)?.connect(addr).await?)
    } else {
        Ok(TcpStream::connect(addr).await?)
    }
}

/// Apply InterfacePeers source-interface bind. No-op on Windows.
pub fn apply_source_interface(socket: &socket2::Socket, iface: &str) -> Result<(), LinkError> {
    if !source_interface_bind_needed(iface) {
        return Ok(());
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // Linux copies at most IFNAMSIZ - 1 bytes. An embedded NUL
        // shortens the name or, at offset zero, clears the binding.
        const IFNAMSIZ: usize = 16;
        if iface.len() >= IFNAMSIZ || iface.as_bytes().contains(&0) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid source interface name",
            )
            .into());
        }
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
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    apply_source_interface(&socket, sintf)?;
    socket.set_nonblocking(true)?;
    Ok(TcpSocket::from_std_stream(socket.into()))
}

/// Leave ordinary clients to Quinn, including its platform-specific defaults.
pub(crate) fn bound_udp(
    addr: SocketAddr,
    iface: &str,
) -> Result<Option<std::net::UdpSocket>, LinkError> {
    if !cfg!(any(target_os = "linux", target_os = "android"))
        || !source_interface_bind_needed(iface)
    {
        return Ok(None);
    }
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    apply_source_interface(&socket, iface)?;
    if addr.is_ipv6() {
        // Match Quinn's best-effort dual-stack policy.
        let _ = socket.set_only_v6(false);
    }
    socket.bind(&addr.into())?;
    Ok(Some(socket.into()))
}

/// Whether a source-interface bind should be applied.
pub fn source_interface_bind_needed(iface: &str) -> bool {
    !iface.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn interface_names_must_reach_the_kernel_intact() {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .unwrap();
        for iface in [
            "\0unused",
            "lo\0unused",
            "abcdefghijklmnop",
            "1234567890123\u{7f51}",
        ] {
            assert!(matches!(
                apply_source_interface(&socket, iface),
                Err(LinkError::Io(error)) if error.kind() == std::io::ErrorKind::InvalidInput
            ));
        }
    }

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
