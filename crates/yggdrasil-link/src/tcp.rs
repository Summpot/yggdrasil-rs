//! TCP link implementation.

use std::net::SocketAddr;
use std::time::Instant;

use async_trait::async_trait;
use tokio::net::TcpStream;
use yggdrasil_types::PublicKey;

use crate::framed::FramedStream;
use crate::link::{Link, LinkConfig, LinkError, LinkInfo};

/// A TCP link.
pub struct TcpLink {
    info: LinkInfo,
    stream: FramedStream<TcpStream>,
}

impl TcpLink {
    /// Create a new TCP link from an established connection.
    pub fn new(
        stream: TcpStream,
        remote_key: PublicKey,
        outbound: bool,
        config: LinkConfig,
    ) -> Result<Self, LinkError> {
        let remote_addr = stream.peer_addr()?;
        let local_addr = stream.local_addr()?;

        Ok(Self {
            info: LinkInfo {
                remote_key,
                remote_addr,
                local_addr,
                link_type: "tcp".to_string(),
                outbound,
                established: Instant::now(),
            },
            stream: FramedStream::new(stream, config.max_message_size),
        })
    }

    /// Connect to a remote address.
    pub async fn connect(
        addr: SocketAddr,
        remote_key: PublicKey,
        config: LinkConfig,
    ) -> Result<Self, LinkError> {
        let stream = tokio::time::timeout(config.timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| LinkError::Timeout)?
            .map_err(LinkError::Io)?;

        Self::new(stream, remote_key, true, config)
    }
}

#[async_trait]
impl Link for TcpLink {
    fn info(&self) -> &LinkInfo {
        &self.info
    }

    async fn send(&self, data: &[u8]) -> Result<(), LinkError> {
        self.stream.send(data).await
    }

    async fn recv(&self) -> Result<Vec<u8>, LinkError> {
        self.stream.recv().await
    }

    async fn close(&self) -> Result<(), LinkError> {
        self.stream.close().await
    }

    fn is_connected(&self) -> bool {
        self.stream.is_connected()
    }
}
