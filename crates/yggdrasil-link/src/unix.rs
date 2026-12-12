//! Unix socket link implementation.
//!
//! This module provides link implementation over Unix domain sockets.

use std::path::Path;
use std::time::Instant;

use async_trait::async_trait;
use tokio::net::{UnixListener, UnixStream};
use yggdrasil_types::PublicKey;

use crate::framed::FramedStream;
use crate::link::{Link, LinkConfig, LinkError, LinkInfo};

/// Bind a filesystem socket in a directory controlled by the caller.
///
/// Peer listeners and admin sockets may reclaim a socket left by an earlier
/// run. Probe non-blockingly before reclaiming a stale stream socket. The
/// caller must still control the directory during the final check and unlink.
pub fn bind_listener(path: &Path) -> std::io::Result<UnixListener> {
    use std::fs;
    use std::io::{Error, ErrorKind};
    use std::os::unix::fs::FileTypeExt;

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => reclaim_stale_socket(path, &meta)?,
        Ok(_) => {
            return Err(Error::new(
                ErrorKind::AlreadyExists,
                "socket path is not a socket",
            ));
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    UnixListener::bind(path)
}

fn reclaim_stale_socket(path: &Path, original: &std::fs::Metadata) -> std::io::Result<()> {
    use socket2::{Domain, SockAddr, Socket, Type};
    use std::fs;
    use std::io::{Error, ErrorKind};
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let probe = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    probe.set_nonblocking(true)?;
    let in_use = || Error::new(ErrorKind::AddrInUse, "Unix socket is in use");
    match probe.connect(&SockAddr::unix(path)?) {
        Ok(()) => return Err(in_use()),
        Err(e) if e.kind() == ErrorKind::ConnectionRefused => {}
        Err(e) => return Err(e),
    }
    // A concurrent startup may have replaced the stale directory entry.
    let current = fs::symlink_metadata(path)?;
    if !current.file_type().is_socket()
        || current.dev() != original.dev()
        || current.ino() != original.ino()
    {
        return Err(in_use());
    }
    fs::remove_file(path)
}

/// A Unix socket link (only available on Unix platforms).
pub struct UnixLink {
    info: LinkInfo,
    stream: FramedStream<UnixStream>,
}

impl UnixLink {
    /// Create a new Unix socket link from an established connection.
    pub fn new(
        stream: UnixStream,
        remote_key: PublicKey,
        outbound: bool,
        config: LinkConfig,
    ) -> Self {
        // Unix sockets don't have traditional addresses, use placeholder
        let placeholder_addr =
            std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::new(0, 0, 0, 0)), 0);

        Self {
            info: LinkInfo {
                remote_key,
                remote_addr: placeholder_addr,
                local_addr: placeholder_addr,
                link_type: "unix".to_string(),
                outbound,
                established: Instant::now(),
            },
            stream: FramedStream::new(stream, config.max_message_size),
        }
    }

    /// Connect to a Unix socket.
    pub async fn connect<P: AsRef<Path>>(
        path: P,
        remote_key: PublicKey,
        config: LinkConfig,
    ) -> Result<Self, LinkError> {
        let stream = tokio::time::timeout(config.timeout, UnixStream::connect(path.as_ref()))
            .await
            .map_err(|_| LinkError::Timeout)?
            .map_err(LinkError::Io)?;

        Ok(Self::new(stream, remote_key, true, config))
    }
}

#[async_trait]
impl Link for UnixLink {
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

#[cfg(test)]
mod listener_tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    #[tokio::test]
    async fn a_datagram_socket_is_not_a_stale_stream() {
        use std::os::unix::net::UnixDatagram;
        let dir = std::env::temp_dir().join(format!("ygg-dgram-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("other.sock");
        let server = UnixDatagram::bind(&path).unwrap();
        assert!(bind_listener(&path).is_err());
        let client = UnixDatagram::unbound().unwrap();
        assert_eq!(client.send_to(b"alive", &path).unwrap(), 5);
        server.set_nonblocking(true).unwrap();
        let mut buf = [0; 5];
        assert_eq!(server.recv(&mut buf).unwrap(), 5);
        assert_eq!(&buf, b"alive");
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[tokio::test]
    async fn reclaims_sockets_but_preserves_other_directory_entries() {
        let dir = std::env::temp_dir().join(format!("ygg-listen-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("nested").join("socket");
        drop(bind_listener(&path).unwrap());
        drop(bind_listener(&path).unwrap());
        fs::remove_file(&path).unwrap();

        let file = dir.join("config");
        fs::write(&file, "keep").unwrap();
        symlink(&file, &path).unwrap();
        for entry in [&file, &path, &dir] {
            assert_eq!(
                bind_listener(entry).unwrap_err().kind(),
                std::io::ErrorKind::AlreadyExists
            );
        }
        assert_eq!(fs::read_link(&path).unwrap(), file);
        assert_eq!(fs::read_to_string(&file).unwrap(), "keep");
        fs::remove_file(file).unwrap();
        fs::remove_file(&path).unwrap();
        fs::remove_dir(path.parent().unwrap()).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
