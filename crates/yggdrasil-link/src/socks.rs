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
    negotiate(stream, auth).await?;
    let request = connect_request(dest_host, dest_port)?;
    stream.write_all(&request).await?;
    read_connect_reply(stream).await
}

async fn negotiate<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    auth: Option<(&str, &str)>,
) -> Result<(), LinkError> {
    // Offer exactly one method. A proxy cannot turn off requested authentication.
    let method = if auth.is_some() { 0x02 } else { 0x00 };
    stream.write_all(&[0x05, 0x01, method]).await?;
    let mut response = [0; 2];
    stream.read_exact(&mut response).await?;
    if response[0] != 0x05 {
        return Err(LinkError::Protocol("invalid SOCKS version".into()));
    }
    if response[1] != method {
        let message = if auth.is_some() {
            "SOCKS proxy rejected username/password auth"
        } else {
            "SOCKS proxy requires authentication"
        };
        return Err(LinkError::Protocol(message.into()));
    }
    if let Some((user, pass)) = auth {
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
    }
    Ok(())
}

fn connect_request(dest_host: &str, dest_port: u16) -> Result<Vec<u8>, LinkError> {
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
    Ok(req)
}

async fn read_connect_reply<S: AsyncRead + Unpin>(stream: &mut S) -> Result<(), LinkError> {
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
    // Consume only the bound address and port. The next byte already belongs
    // to the tunnel and may arrive in the same read.
    let address_len = match hdr[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => stream.read_u8().await? as usize,
        atyp => {
            return Err(LinkError::Protocol(format!(
                "unknown SOCKS address type {atyp}"
            )));
        }
    };
    let mut bound = [0u8; u8::MAX as usize + 2];
    stream.read_exact(&mut bound[..address_len + 2]).await?;
    Ok(())
}

#[cfg(test)]
mod tests;
