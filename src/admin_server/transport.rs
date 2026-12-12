//! Admin endpoints share one JSON lines protocol and read budget.

use std::{
    io,
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::{sync::oneshot, task::JoinSet};

use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;

use super::{AdminRequest, AdminRequestEcho, AdminResponse, AdminServer, AdminServerError};
use crate::admin::Endpoint;

const ADMIN_MAX_REQUEST_BYTES: usize = 1024 * 1024;
const ADMIN_READ_TIMEOUT: Duration = Duration::from_secs(10);

// Keep asynchronous bind and shutdown serialized. State is published only
// after a successful bind and remains readable by the synchronous status API.
#[derive(Default)]
pub(super) struct Lifecycle {
    change: tokio::sync::Mutex<()>,
    active: parking_lot::Mutex<Option<Active>>,
}

enum Active {
    Disabled,
    Listening {
        shutdown: oneshot::Sender<()>,
        task: tokio::task::JoinHandle<()>,
    },
}

impl AdminServer {
    /// Start the admin server.
    pub async fn start(self: &Arc<Self>) -> Result<(), AdminServerError> {
        let _change = self.lifecycle.change.lock().await;
        if self.is_running() {
            return Err(AdminServerError::AlreadyStarted);
        }

        let active = if self.listen_addr.is_empty() || self.listen_addr == "none" {
            tracing::debug!("Admin socket disabled");
            Active::Disabled
        } else {
            let listener = Listener::bind(&self.listen_addr).await?;
            let (shutdown, stop) = oneshot::channel();
            let task = tokio::spawn(listener.serve(Arc::downgrade(self), stop));
            Active::Listening { shutdown, task }
        };
        *self.lifecycle.active.lock() = Some(active);
        Ok(())
    }

    /// Stop accepting requests and close this listener's keepalive sessions.
    pub async fn stop(&self) -> Result<(), AdminServerError> {
        let _change = self.lifecycle.change.lock().await;
        let active = self.lifecycle.active.lock().take();
        if let Some(Active::Listening { shutdown, task }) = active {
            let _ = shutdown.send(());
            if let Err(error) = task.await {
                tracing::warn!(%error, "Admin listener stopped unexpectedly");
            }
        }
        Ok(())
    }

    /// Check if running. Explicitly disabled endpoints still have a lifecycle.
    pub fn is_running(&self) -> bool {
        self.lifecycle.active.lock().is_some()
    }
}

enum Listener {
    Tcp(TcpListener),
    #[cfg(unix)]
    Unix(UnixListener),
}

impl Listener {
    async fn bind(address: &str) -> Result<Self, AdminServerError> {
        match Endpoint::parse(address) {
            Endpoint::Tcp(addr) => {
                let listener = TcpListener::bind(addr).await?;
                tracing::info!(address = addr, "Admin socket listening on TCP");
                Ok(Self::Tcp(listener))
            }
            #[cfg(unix)]
            Endpoint::Unix(path) => {
                let listener = yggdrasil_link::unix::bind_listener(std::path::Path::new(path))?;
                tracing::info!(path, "Admin socket listening on Unix socket");
                Ok(Self::Unix(listener))
            }
            #[cfg(not(unix))]
            Endpoint::Unix(_) => Err(AdminServerError::InvalidEndpoint(
                "Unix sockets not supported on this platform".to_string(),
            )),
        }
    }

    async fn serve(self, server: Weak<AdminServer>, mut stop: oneshot::Receiver<()>) {
        let mut clients = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                // The sender is also dropped with the last server owner.
                _ = &mut stop => break,
                result = self.accept(&server, &mut clients) => {
                    if let Err(error) = result {
                        tracing::warn!(%error, "Failed to accept admin connection");
                    }
                }
            }
            while clients.try_join_next().is_some() {}
        }
        drop(self);
        clients.shutdown().await;
    }

    async fn accept(
        &self,
        server: &Weak<AdminServer>,
        clients: &mut JoinSet<()>,
    ) -> io::Result<()> {
        match self {
            Self::Tcp(listener) => {
                let (stream, addr) = listener.accept().await?;
                tracing::debug!(peer = %addr, "Admin connection accepted");
                clients.spawn(serve_connection(stream, server.clone()));
            }
            #[cfg(unix)]
            Self::Unix(listener) => {
                let (stream, _) = listener.accept().await?;
                tracing::debug!("Admin connection accepted");
                clients.spawn(serve_connection(stream, server.clone()));
            }
        }
        Ok(())
    }
}

async fn serve_connection(stream: impl AsyncRead + AsyncWrite + Unpin, server: Weak<AdminServer>) {
    if let Err(e) = handle_connection(stream, server).await {
        tracing::debug!(error = %e, "Admin connection error");
    }
}

async fn handle_connection(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    server: Weak<AdminServer>,
) -> Result<(), AdminServerError> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    loop {
        line.clear();
        if read_admin_line(&mut reader, &mut line).await? == 0 {
            break;
        }
        let (response, keepalive) = match serde_json::from_str::<AdminRequest>(&line) {
            Ok(request) => {
                let Some(owner) = server.upgrade() else { break };
                (owner.handle_request(&request).await, request.keepalive)
            }
            // Malformed lines have no keepalive flag. Allow the caller to retry.
            Err(e) => (
                AdminResponse::new(
                    AdminRequestEcho {
                        request: String::new(),
                        arguments: None,
                    },
                    Err(format!("Failed to parse request: {e}")),
                ),
                true,
            ),
        };
        let mut frame = serde_json::to_vec(&response)?;
        frame.push(b'\n');
        let writer = reader.get_mut();
        writer.write_all(&frame).await?;
        writer.flush().await?;
        if !keepalive {
            break;
        }
    }
    Ok(())
}

async fn read_admin_line(
    reader: &mut (impl AsyncBufRead + Unpin),
    line: &mut String,
) -> Result<usize, AdminServerError> {
    // Count the newline and read at most one byte beyond the limit, even
    // when the sender never terminates the line.
    let mut bounded = reader.take(ADMIN_MAX_REQUEST_BYTES as u64 + 1);
    let n = tokio::time::timeout(ADMIN_READ_TIMEOUT, bounded.read_line(line))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "admin read timed out"))??;
    if line.len() > ADMIN_MAX_REQUEST_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "admin request exceeds 1MB limit",
        )
        .into());
    }
    Ok(n)
}

#[cfg(test)]
mod tests;
