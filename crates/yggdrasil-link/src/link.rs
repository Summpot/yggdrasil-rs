//! Core link types and traits.

use std::net::SocketAddr;
use std::time::Instant;

use async_trait::async_trait;
use tokio::sync::watch;
use yggdrasil_types::PublicKey;

/// Reserved URI option for the node handshake.
pub(crate) const PASSWORD: &str = "password";

/// Link configuration.
#[derive(Debug, Clone)]
pub struct LinkConfig {
    /// Whether to use TLS.
    pub use_tls: bool,
    /// Connection timeout.
    pub timeout: std::time::Duration,
    /// Maximum message size.
    pub max_message_size: usize,
}

impl Default for LinkConfig {
    fn default() -> Self {
        Self {
            use_tls: true,
            timeout: std::time::Duration::from_secs(30),
            max_message_size: 65535,
        }
    }
}

/// Information about a link.
#[derive(Debug, Clone)]
pub struct LinkInfo {
    /// Remote public key.
    pub remote_key: PublicKey,
    /// Remote address.
    pub remote_addr: SocketAddr,
    /// Local address.
    pub local_addr: SocketAddr,
    /// Link type (tcp, tls, quic, etc.).
    pub link_type: String,
    /// Whether this is an outbound link.
    pub outbound: bool,
    /// Time when the link was established.
    pub established: Instant,
}

/// Local close must wake both the active read and any waiting on its lock.
/// A late subscriber sees the same state as an existing waiter.
pub(crate) struct CloseSignal(watch::Sender<bool>);

impl CloseSignal {
    pub(crate) fn new() -> Self {
        Self(watch::channel(false).0)
    }

    pub(crate) fn close(&self) {
        self.0.send_replace(true);
    }

    pub(crate) fn is_closed(&self) -> bool {
        *self.0.borrow()
    }

    pub(crate) async fn while_open<T>(
        &self,
        read: impl Future<Output = Result<T, LinkError>>,
    ) -> Result<T, LinkError> {
        let mut closed = self.0.subscribe();
        tokio::select! {
            biased;
            _ = closed.wait_for(|&closed| closed) => Err(LinkError::Closed),
            result = read => result,
        }
    }
}

/// A network link to a peer.
#[async_trait]
pub trait Link: Send + Sync {
    /// Get the link information.
    fn info(&self) -> &LinkInfo;

    /// Send a message through the link.
    async fn send(&self, data: &[u8]) -> Result<(), LinkError>;

    /// Receive a message from the link.
    async fn recv(&self) -> Result<Vec<u8>, LinkError>;

    /// Close the link.
    async fn close(&self) -> Result<(), LinkError>;

    /// Check if the link is still connected.
    fn is_connected(&self) -> bool;
}

/// Errors that can occur with links.
#[derive(Debug, thiserror::Error)]
pub enum LinkError {
    #[error("connection closed")]
    Closed,
    #[error("connection timeout")]
    Timeout,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("message too large: {size} > {max}")]
    MessageTooLarge { size: usize, max: usize },
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("invalid priority value")]
    PriorityInvalid,
    #[error("invalid password supplied")]
    PasswordInvalid,
    #[error("max backoff duration invalid")]
    MaxBackoffInvalid,
    #[error("empty peering URI")]
    EmptyUri,
    #[error("node public key that does not match pinned keys")]
    PinnedKey,
    #[error("pinned public key is invalid")]
    PinnedKeyInvalid,
}

/// Diagnostic label for a peering URI. Never log userinfo, paths, options or
/// malformed input. The original string is still used for identity and admin.
pub fn endpoint_for_log(uri: &str) -> String {
    use url::Position::{AfterPort, BeforeHost};

    match url::Url::parse(uri) {
        Ok(url) if url.has_host() => {
            format!("{}://{}", url.scheme(), &url[BeforeHost..AfterPort])
        }
        Ok(url) => format!("{}://", url.scheme()),
        Err(_) => "<invalid>".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::endpoint_for_log;

    #[test]
    fn endpoint_only_includes_scheme_host_and_port() {
        assert_eq!(
            endpoint_for_log("socks://user:password@[::1]:8080/peer?password=secret#more"),
            "socks://[::1]:8080"
        );
        assert_eq!(
            endpoint_for_log("unix:///private/path?password=secret"),
            "unix://"
        );
        assert_eq!(endpoint_for_log("bad input?password=secret"), "<invalid>");
    }
}
