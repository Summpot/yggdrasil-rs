//! The original string identifies a peer. URL parsing is only for interpreting
//! options and resolving transport addresses.
use std::net::SocketAddr;
use std::time::Duration;
use url::Url;
use yggdrasil_types::PublicKey;

use crate::LinkError;
use crate::link::PASSWORD;

/// Minimum `?maxbackoff=` duration accepted in a peering URI.
pub const MINIMUM_BACKOFF: Duration = Duration::from_secs(5);

/// Parsed query options from a peering or listen URI.
#[derive(Clone)]
pub struct LinkUriOptions {
    pub priority: u8,
    pub password: Vec<u8>,
    pub max_backoff: Duration,
    pub tls_sni: Option<String>,
    pub origin: Option<String>,
    /// Ed25519 keys from `?key=` that the remote must match after handshake.
    pub pinned_keys: Vec<PublicKey>,
}

impl std::fmt::Debug for LinkUriOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkUriOptions")
            .field("priority", &self.priority)
            .field("max_backoff", &self.max_backoff)
            .field("password_set", &!self.password.is_empty())
            .field("pinned_keys", &self.pinned_keys)
            .finish_non_exhaustive()
    }
}

impl Default for LinkUriOptions {
    fn default() -> Self {
        Self {
            priority: 0,
            password: Vec::new(),
            max_backoff: Duration::from_secs(1 << 12),
            tls_sni: None,
            origin: None,
            pinned_keys: Vec::new(),
        }
    }
}

/// Parse URI query options used by Listen/Peers, matching yggdrasil-go.
pub fn parse_link_uri_options(uri: &str) -> Result<LinkUriOptions, LinkError> {
    options_from_url(&parse_url(uri)?)
}

/// Validate a persistent destination before starting its asynchronous retries.
/// Hostnames are resolved by the dialer on each connection attempt.
pub fn validate_peer_uri(uri: &str) -> Result<(), LinkError> {
    let peer = PeerUri::parse(uri)?;
    match peer.scheme()? {
        "tcp" | "tls" | "ws" | "wss" | "quic" => {
            if !peer.url.has_host() || peer.url.port_or_known_default().unwrap_or(0) == 0 {
                return Err(LinkError::Protocol(
                    "expected a peer host and nonzero port".into(),
                ));
            }
        }
        "socks" | "sockstls" => {
            crate::socks::parse_socks_url(&peer.url)?;
        }
        #[cfg(unix)]
        "unix" => {
            peer.unix_path()?;
        }
        _ => return Err(LinkError::Protocol("unsupported peer protocol".into())),
    }
    Ok(())
}

/// Check listener syntax and options without resolving names or binding sockets.
pub fn validate_listen_uri(uri: &str) -> Result<(), LinkError> {
    ListenUri::parse(uri).map(drop)
}

pub(super) enum ListenUri {
    Stream(PeerUri),
    Quic(PeerUri),
    #[cfg(unix)]
    Unix(PeerUri),
}

impl ListenUri {
    pub(super) fn parse(uri: &str) -> Result<Self, LinkError> {
        let endpoint = PeerUri::parse(uri)?;
        // The URL parser normalizes scheme case. Check the original separator
        // as well, just as we do for outbound peers.
        endpoint.scheme()?;
        match endpoint.url.scheme() {
            "tcp" | "tls" | "ws" | "wss" | "quic" => {
                if !endpoint.url.has_host() {
                    return Err(LinkError::Protocol("URI missing host".into()));
                }
                if endpoint.url.scheme() == "quic" {
                    Ok(Self::Quic(endpoint))
                } else {
                    Ok(Self::Stream(endpoint))
                }
            }
            #[cfg(unix)]
            "unix" => {
                endpoint.unix_path()?;
                Ok(Self::Unix(endpoint))
            }
            "socks" | "sockstls" => Err(LinkError::Protocol("SOCKS listener not supported".into())),
            other => Err(LinkError::Protocol(format!(
                "unsupported protocol: {other}"
            ))),
        }
    }
}

fn parse_url(uri: &str) -> Result<Url, LinkError> {
    Url::parse(uri).map_err(|e| LinkError::Protocol(e.to_string()))
}

const PIN: &str = "key";

fn parse_pin(value: &str) -> Result<PublicKey, LinkError> {
    let bytes = hex::decode(value.trim()).map_err(|_| LinkError::PinnedKeyInvalid)?;
    PublicKey::from_bytes(&bytes).map_err(|_| LinkError::PinnedKeyInvalid)
}

/// External streams supply their own priority, password and transport.
/// For a URL label, validate pins independently of those unused options.
pub(super) fn stream_pins(label: &str) -> Result<Vec<PublicKey>, LinkError> {
    let Ok(url) = Url::parse(label) else {
        return Ok(Vec::new()); // Legacy opaque stream label.
    };
    url.query_pairs()
        .filter(|(name, _)| name == PIN)
        .map(|(_, value)| parse_pin(&value))
        .collect()
}

fn options_from_url(parsed: &Url) -> Result<LinkUriOptions, LinkError> {
    let mut options = LinkUriOptions::default();

    for (key, value) in parsed.query_pairs() {
        match key.as_ref() {
            "priority" => {
                options.priority = value
                    .parse::<u8>()
                    .map_err(|_| LinkError::PriorityInvalid)?;
            }
            PASSWORD => {
                if value.len() > 64 {
                    return Err(LinkError::PasswordInvalid);
                }
                options.password = value.as_bytes().to_vec();
            }
            "maxbackoff" => {
                let secs = parse_go_duration(&value)?;
                if secs < MINIMUM_BACKOFF {
                    return Err(LinkError::MaxBackoffInvalid);
                }
                options.max_backoff = secs;
            }
            "sni" => {
                if value.parse::<std::net::IpAddr>().is_err() {
                    options.tls_sni = Some(value.into_owned());
                }
            }
            "origin" => {
                options.origin = Some(value.into_owned());
            }
            PIN => options.pinned_keys.push(parse_pin(&value)?),
            _ => {}
        }
    }

    if options.tls_sni.is_none() {
        options.tls_sni = parsed
            .host_str()
            .filter(|host| host.parse::<std::net::IpAddr>().is_err())
            .map(str::to_owned);
    }

    Ok(options)
}

pub(super) struct PeerUri {
    pub(super) raw: String,
    pub(super) url: Url,
    pub(super) options: LinkUriOptions,
}

impl PeerUri {
    pub(super) fn parse(raw: impl Into<String>) -> Result<Self, LinkError> {
        let raw = raw.into();
        if raw.trim().is_empty() {
            return Err(LinkError::EmptyUri);
        }
        let url = parse_url(&raw)?;
        let options = options_from_url(&url)?;
        Ok(Self { raw, url, options })
    }

    // Listeners ignore case. Dialers require an exact scheme and "://".
    pub(super) fn scheme(&self) -> Result<&str, LinkError> {
        self.raw
            .split_once("://")
            .map(|(scheme, _)| scheme)
            // A separator inside the query must never turn a credential into
            // an "unsupported protocol" error or a diagnostic label.
            .filter(|scheme| scheme.eq_ignore_ascii_case(self.url.scheme()))
            .ok_or_else(|| LinkError::Protocol("URI missing protocol scheme (e.g., tls://)".into()))
    }

    pub(super) fn apply_defaults(&mut self, priority: u8, password: &[u8]) {
        if self.options.priority == 0 {
            self.options.priority = priority;
        }
        if self.options.password.is_empty() {
            self.options.password.extend_from_slice(password);
        }
    }

    fn host_port(&self) -> Result<String, LinkError> {
        // Url::host_str retains brackets on IPv6 literals.
        let host = self
            .url
            .host_str()
            .ok_or_else(|| LinkError::Protocol("URI missing host".into()))?;
        Ok(format!(
            "{host}:{}",
            self.url.port_or_known_default().unwrap_or(0)
        ))
    }

    // Resolve afresh on each attempt, including reconnects after a DNS change.
    pub(super) async fn resolve(&self) -> Result<SocketAddr, LinkError> {
        tokio::net::lookup_host(self.host_port()?)
            .await
            .map_err(|e| LinkError::Io(std::io::Error::other(e)))?
            .next()
            .ok_or_else(|| LinkError::Protocol("URI did not resolve to an address".into()))
    }

    #[cfg(unix)]
    pub(super) fn unix_path(&self) -> Result<&str, LinkError> {
        let path = self.url.path();
        if path.is_empty() {
            return Err(LinkError::Protocol("unix URI missing path".into()));
        }
        Ok(path)
    }
}

/// Parse Go-style duration strings such as `5s`, `1m`, `1h`.
fn parse_go_duration(value: &str) -> Result<Duration, LinkError> {
    let value = value.trim();
    if value.is_empty() {
        return Err(LinkError::MaxBackoffInvalid);
    }
    let mut num_end = 0;
    for (i, c) in value.char_indices() {
        if c.is_ascii_digit() || c == '.' {
            num_end = i + c.len_utf8();
        } else {
            break;
        }
    }
    if num_end == 0 {
        return Err(LinkError::MaxBackoffInvalid);
    }
    let n: f64 = value[..num_end]
        .parse()
        .map_err(|_| LinkError::MaxBackoffInvalid)?;
    let unit = &value[num_end..];
    let secs = match unit {
        "ns" => n / 1_000_000_000.0,
        "us" | "µs" => n / 1_000_000.0,
        "ms" => n / 1_000.0,
        "s" => n,
        "m" => n * 60.0,
        "h" => n * 3600.0,
        _ => return Err(LinkError::MaxBackoffInvalid),
    };
    Duration::try_from_secs_f64(secs).map_err(|_| LinkError::MaxBackoffInvalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use yggdrasil_types::PrivateKey;

    #[test]
    fn peer_and_listener_validation_do_not_bind_or_resolve() {
        assert!(validate_peer_uri("tls://example.invalid:9000").is_ok());
        assert!(validate_peer_uri("wss://example.invalid/peer").is_ok());
        assert!(validate_peer_uri("tls://example.invalid:0").is_err());
        assert!(validate_listen_uri("TLS://example.invalid:0").is_ok());
        assert!(validate_listen_uri("socks://example.invalid:8000").is_err());
        assert!(validate_listen_uri("tcp:///no-host").is_err());
        assert!(validate_listen_uri("quic://[::]:0?priority=999").is_err());
    }

    #[test]
    fn test_parse_link_uri_options() {
        let options = parse_link_uri_options(
            "tls://example.com:1234?priority=1&password=secret&maxbackoff=10s&sni=foo&origin=http://bar",
        )
        .unwrap();
        assert_eq!(options.priority, 1);
        assert_eq!(options.password, b"secret");
        assert_eq!(options.max_backoff, Duration::from_secs(10));
        assert_eq!(options.tls_sni.as_deref(), Some("foo"));
        assert_eq!(options.origin.as_deref(), Some("http://bar"));
    }

    #[test]
    fn test_sni_defaults_to_hostname() {
        let options = parse_link_uri_options("tls://peer.example:1234").unwrap();
        assert_eq!(options.tls_sni.as_deref(), Some("peer.example"));
    }

    #[test]
    fn test_maxbackoff_below_minimum_is_rejected() {
        let err = parse_link_uri_options("tls://example.com:1?maxbackoff=1s").unwrap_err();
        assert!(matches!(err, LinkError::MaxBackoffInvalid));
    }

    #[test]
    fn test_host_port_ignores_query() {
        assert_eq!(
            PeerUri::parse("tls://example.com:1234?password=x")
                .unwrap()
                .host_port()
                .unwrap(),
            "example.com:1234"
        );
        assert_eq!(
            PeerUri::parse("tls://[::1]:0?password=x")
                .unwrap()
                .host_port()
                .unwrap(),
            "[::1]:0"
        );
    }

    #[test]
    fn parse_key_pins_ed25519() {
        let pk = PrivateKey::generate().public_key();
        let uri = format!("tcp://127.0.0.1:1?key={}", hex::encode(pk.as_bytes()));
        let options = parse_link_uri_options(&uri).unwrap();
        assert_eq!(options.pinned_keys, vec![pk]);
        let err = parse_link_uri_options("tcp://127.0.0.1:1?key=zz").unwrap_err();
        assert!(matches!(err, LinkError::PinnedKeyInvalid));
    }
}
