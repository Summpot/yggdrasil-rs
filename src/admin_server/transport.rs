//! Admin endpoints share one JSON lines protocol and read budget.

use std::{io, sync::Arc, time::Duration};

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

impl AdminServer {
    /// Start the admin server.
    pub async fn start(self: &Arc<Self>) -> Result<(), AdminServerError> {
        {
            let mut running = self.running.write();
            if *running {
                return Err(AdminServerError::AlreadyStarted);
            }
            *running = true;
        }

        if self.listen_addr.is_empty() || self.listen_addr == "none" {
            tracing::debug!("Admin socket disabled");
            return Ok(());
        }

        let listener = Listener::bind(&self.listen_addr).await?;
        let mut shutdown = self.shutdown_tx.subscribe();
        let server = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    result = listener.accept(&server) => {
                        if let Err(e) = result {
                            tracing::warn!(error = %e, "Failed to accept admin connection");
                        }
                    }
                    _ = shutdown.recv() => {
                        tracing::debug!("Admin server shutting down");
                        break;
                    }
                }
            }
        });
        Ok(())
    }

    /// Stop the admin server.
    pub async fn stop(&self) -> Result<(), AdminServerError> {
        let mut running = self.running.write();
        if !*running {
            return Ok(());
        }
        *running = false;

        let _ = self.shutdown_tx.send(());
        tracing::info!("Admin server stopped");
        Ok(())
    }

    /// Check if running.
    pub fn is_running(&self) -> bool {
        *self.running.read()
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
                let socket = std::path::Path::new(path);
                if socket.exists() {
                    std::fs::remove_file(socket)?;
                }
                if let Some(parent) = socket.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let listener = UnixListener::bind(socket)?;
                tracing::info!(path, "Admin socket listening on Unix socket");
                Ok(Self::Unix(listener))
            }
            #[cfg(not(unix))]
            Endpoint::Unix(_) => Err(AdminServerError::InvalidEndpoint(
                "Unix sockets not supported on this platform".to_string(),
            )),
        }
    }

    async fn accept(&self, server: &Arc<AdminServer>) -> io::Result<()> {
        match self {
            Self::Tcp(listener) => {
                let (stream, addr) = listener.accept().await?;
                tracing::debug!(peer = %addr, "Admin connection accepted");
                spawn_connection(stream, server.clone());
            }
            #[cfg(unix)]
            Self::Unix(listener) => {
                let (stream, _) = listener.accept().await?;
                tracing::debug!("Admin connection accepted");
                spawn_connection(stream, server.clone());
            }
        }
        Ok(())
    }
}

fn spawn_connection(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    server: Arc<AdminServer>,
) {
    tokio::spawn(async move {
        if let Err(e) = handle_connection(stream, server).await {
            tracing::debug!(error = %e, "Admin connection error");
        }
    });
}

async fn handle_connection(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    server: Arc<AdminServer>,
) -> Result<(), AdminServerError> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    loop {
        line.clear();
        if read_admin_line(&mut reader, &mut line).await? == 0 {
            break;
        }
        let (response, keepalive) = match serde_json::from_str::<AdminRequest>(&line) {
            Ok(request) => (server.handle_request(&request).await, request.keepalive),
            // Malformed lines have no keepalive flag. Allow the caller to retry.
            Err(e) => (
                AdminResponse {
                    status: "error".into(),
                    error: Some(format!("Failed to parse request: {e}")),
                    request: AdminRequestEcho {
                        request: String::new(),
                        arguments: None,
                    },
                    response: None,
                },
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
