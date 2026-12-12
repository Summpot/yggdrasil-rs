//! SOCKS5 CONNECT client used by `socks://` and `sockstls://` peering URIs.
//!
//! Listen is unsupported, matching yggdrasil-go. The URI form is
//! `socks://[user:pass@]proxyhost:port/targethost:targetport`.

use std::net::{IpAddr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;

use crate::link::LinkError;

/// Parsed `socks://` / `sockstls://` peering URI.
#[derive(Clone)]
pub struct SocksTarget {
    /// SOCKS5 proxy socket address.
    pub proxy: SocketAddr,
    /// Destination host passed in the CONNECT request.
    pub dest_host: String,
    /// Destination port passed in the CONNECT request.
    pub dest_port: u16,
    /// Optional username/password for method 0x02.
    pub auth: Option<(String, String)>,
}

impl std::fmt::Debug for SocksTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SocksTarget")
            .field("proxy", &self.proxy)
            .field("dest_port", &self.dest_port)
            .field("authenticated", &self.auth.is_some())
            .finish_non_exhaustive()
    }
}

/// Parse a `socks://` or `sockstls://` URI.
pub fn parse_socks_uri(uri: &str) -> Result<SocksTarget, LinkError> {
    let parsed = Url::parse(uri).map_err(|e| LinkError::Protocol(e.to_string()))?;
    parse_socks_url(&parsed)
}

pub(crate) fn parse_socks_url(parsed: &Url) -> Result<SocksTarget, LinkError> {
    let scheme = parsed.scheme();
    if scheme != "socks" && scheme != "sockstls" {
        return Err(LinkError::Protocol(format!(
            "expected socks:// or sockstls://, got {scheme}://"
        )));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| LinkError::Protocol("SOCKS URI missing proxy host".to_string()))?;
    let port = parsed.port().unwrap_or(1080);
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let proxy_hostport = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let proxy: SocketAddr = proxy_hostport.parse().map_err(|e| {
        LinkError::Protocol(format!("invalid SOCKS proxy address {proxy_hostport}: {e}"))
    })?;

    let path = parsed.path().trim_matches('/');
    if path.is_empty() {
        return Err(LinkError::Protocol(
            "SOCKS URI missing destination path (host:port)".to_string(),
        ));
    }
    let (dest_host, dest_port) = split_host_port(path)?;

    let auth = if !parsed.username().is_empty() {
        Some((
            parsed.username().to_string(),
            parsed.password().unwrap_or("").to_string(),
        ))
    } else {
        None
    };

    Ok(SocksTarget {
        proxy,
        dest_host,
        dest_port,
        auth,
    })
}

fn split_host_port(value: &str) -> Result<(String, u16), LinkError> {
    if let Some(rest) = value.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| LinkError::Protocol("invalid IPv6 destination in SOCKS path".into()))?;
        let host = rest[..end].to_string();
        let port_part = rest[end + 1..]
            .strip_prefix(':')
            .ok_or_else(|| LinkError::Protocol("SOCKS destination missing port".into()))?;
        let port = port_part
            .parse::<u16>()
            .map_err(|_| LinkError::Protocol("invalid SOCKS destination port".into()))?;
        return Ok((host, port));
    }
    let (host, port) = value
        .rsplit_once(':')
        .ok_or_else(|| LinkError::Protocol("SOCKS destination missing port".into()))?;
    let port = port
        .parse::<u16>()
        .map_err(|_| LinkError::Protocol("invalid SOCKS destination port".into()))?;
    Ok((host.to_string(), port))
}

/// Dial the SOCKS5 proxy and CONNECT to the destination.
pub async fn socks5_dial(target: &SocksTarget) -> Result<TcpStream, LinkError> {
    socks5_dial_on(target, "").await
}

pub(crate) async fn socks5_dial_on(
    target: &SocksTarget,
    iface: &str,
) -> Result<TcpStream, LinkError> {
    let mut stream = crate::interface::connect_with_timeout(target.proxy, iface).await?;
    socks5_connect(
        &mut stream,
        &target.dest_host,
        target.dest_port,
        target.auth.as_ref().map(|(u, p)| (u.as_str(), p.as_str())),
    )
    .await?;
    Ok(stream)
}

/// Perform SOCKS5 greeting + CONNECT on an already-open stream.
pub async fn socks5_connect<S>(
    stream: &mut S,
    dest_host: &str,
    dest_port: u16,
    auth: Option<(&str, &str)>,
) -> Result<(), LinkError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if let Some((user, pass)) = auth {
        stream.write_all(&[0x05, 0x01, 0x02]).await?;
        let mut resp = [0u8; 2];
        stream.read_exact(&mut resp).await?;
        if resp[0] != 0x05 {
            return Err(LinkError::Protocol("invalid SOCKS version".into()));
        }
        if resp[1] != 0x02 {
            return Err(LinkError::Protocol(
                "SOCKS proxy rejected username/password auth".into(),
            ));
        }
        if user.len() > 255 || pass.len() > 255 {
            return Err(LinkError::Protocol("SOCKS credentials too long".into()));
        }
        let mut auth_buf = Vec::with_capacity(3 + user.len() + pass.len());
        auth_buf.push(0x01);
        auth_buf.push(user.len() as u8);
        auth_buf.extend_from_slice(user.as_bytes());
        auth_buf.push(pass.len() as u8);
        auth_buf.extend_from_slice(pass.as_bytes());
        stream.write_all(&auth_buf).await?;
        let mut auth_resp = [0u8; 2];
        stream.read_exact(&mut auth_resp).await?;
        if auth_resp[1] != 0x00 {
            return Err(LinkError::Protocol("SOCKS authentication failed".into()));
        }
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut resp = [0u8; 2];
        stream.read_exact(&mut resp).await?;
        if resp[0] != 0x05 {
            return Err(LinkError::Protocol("invalid SOCKS version".into()));
        }
        if resp[1] != 0x00 {
            return Err(LinkError::Protocol(
                "SOCKS proxy requires authentication".into(),
            ));
        }
    }

    let mut req = vec![0x05, 0x01, 0x00];
    if let Ok(ip) = dest_host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        if dest_host.len() > 255 {
            return Err(LinkError::Protocol("SOCKS domain name too long".into()));
        }
        req.push(0x03);
        req.push(dest_host.len() as u8);
        req.extend_from_slice(dest_host.as_bytes());
    }
    req.extend_from_slice(&dest_port.to_be_bytes());
    stream.write_all(&req).await?;

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        return Err(LinkError::Protocol("invalid SOCKS version in reply".into()));
    }
    if hdr[1] != 0x00 {
        return Err(LinkError::Protocol(format!(
            "SOCKS CONNECT failed with status {}",
            hdr[1]
        )));
    }
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 4 + 2];
            stream.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 16 + 2];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut skip = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut skip).await?;
        }
        atyp => {
            return Err(LinkError::Protocol(format!(
                "unknown SOCKS address type {atyp}"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    #[test]
    fn parse_socks_basic() {
        let t = parse_socks_uri("socks://127.0.0.1:1080/192.0.2.1:12345").unwrap();
        assert_eq!(t.proxy, "127.0.0.1:1080".parse().unwrap());
        assert_eq!(t.dest_host, "192.0.2.1");
        assert_eq!(t.dest_port, 12345);
        assert!(t.auth.is_none());
    }

    #[test]
    fn parse_socks_auth_and_ipv6_dest() {
        let t = parse_socks_uri("sockstls://user:secret@10.0.0.1:9050/[::1]:1234").unwrap();
        assert_eq!(t.proxy, "10.0.0.1:9050".parse().unwrap());
        assert_eq!(t.dest_host, "::1");
        assert_eq!(t.dest_port, 1234);
        assert_eq!(
            t.auth.as_ref().map(|(u, p)| (u.as_str(), p.as_str())),
            Some(("user", "secret"))
        );
    }

    #[tokio::test]
    async fn socks5_connect_no_auth_ipv4() {
        let (mut client, mut server) = duplex(1024);
        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 3];
            server.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, &[0x05, 0x01, 0x00]);
            server.write_all(&[0x05, 0x00]).await.unwrap();
            let mut req = [0u8; 10];
            server.read_exact(&mut req).await.unwrap();
            assert_eq!(req[0], 0x05);
            assert_eq!(req[1], 0x01);
            assert_eq!(req[3], 0x01);
            assert_eq!(&req[4..8], &[127, 0, 0, 1]);
            assert_eq!(&req[8..10], &1234u16.to_be_bytes());
            server
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
        });
        socks5_connect(&mut client, "127.0.0.1", 1234, None)
            .await
            .unwrap();
        server_task.await.unwrap();
    }
}
