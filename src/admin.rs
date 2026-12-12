//! Admin socket client for communicating with a running Yggdrasil node.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

const CLIENT_TIMEOUT: Option<Duration> = Some(Duration::from_secs(30));

/// Both ends accept plain TCP addresses as well as explicit schemes.
pub(crate) enum Endpoint<'a> {
    Tcp(&'a str),
    Unix(&'a str),
}

impl<'a> Endpoint<'a> {
    pub(crate) fn parse(address: &'a str) -> Self {
        match address.strip_prefix("unix://") {
            Some(path) => Self::Unix(path),
            None => Self::Tcp(address.strip_prefix("tcp://").unwrap_or(address)),
        }
    }
}

/// Admin client errors.
#[derive(Debug, Error)]
pub enum AdminError {
    #[error("connection error: {0}")]
    Connection(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("admin socket error: {0}")]
    AdminSocket(String),
    #[error("invalid endpoint: {0}")]
    InvalidEndpoint(String),
}

/// Admin socket request.
#[derive(Debug, Serialize)]
pub struct AdminRequest {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arguments: Option<serde_json::Value>,
}

/// Admin socket response.
#[derive(Debug, Deserialize)]
pub struct AdminResponse {
    pub status: String,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub response: Option<serde_json::Value>,
}

/// Admin client for communicating with a running Yggdrasil node.
pub struct AdminClient {
    endpoint: String,
}

impl AdminClient {
    /// Create a new admin client.
    pub fn new(endpoint: &str) -> Self {
        Self {
            endpoint: endpoint.to_string(),
        }
    }

    /// Send a request and receive a response.
    pub fn request(
        &self,
        name: &str,
        args: Option<serde_json::Value>,
    ) -> Result<AdminResponse, AdminError> {
        let request = AdminRequest {
            name: name.to_string(),
            arguments: args,
        };

        let request_json = serde_json::to_string(&request)?;
        let response_json = self.send_raw(&request_json)?;
        let response: AdminResponse = serde_json::from_str(&response_json)?;

        if response.status == "error" {
            return Err(AdminError::AdminSocket(
                response
                    .error
                    .unwrap_or_else(|| "unknown error".to_string()),
            ));
        }

        Ok(response)
    }

    fn send_raw(&self, request: &str) -> Result<String, AdminError> {
        match Endpoint::parse(&self.endpoint) {
            Endpoint::Tcp(addr) => {
                let stream = TcpStream::connect(addr).map_err(|e| {
                    AdminError::Connection(format!("failed to connect to {addr}: {e}"))
                })?;
                stream.set_read_timeout(CLIENT_TIMEOUT)?;
                stream.set_write_timeout(CLIENT_TIMEOUT)?;
                exchange(stream, request)
            }
            #[cfg(unix)]
            Endpoint::Unix(path) => {
                let stream = UnixStream::connect(path).map_err(|e| {
                    AdminError::Connection(format!("failed to connect to {path}: {e}"))
                })?;
                stream.set_read_timeout(CLIENT_TIMEOUT)?;
                stream.set_write_timeout(CLIENT_TIMEOUT)?;
                exchange(stream, request)
            }
            #[cfg(not(unix))]
            Endpoint::Unix(_path) => Err(AdminError::InvalidEndpoint(
                "Unix sockets are not supported on this platform".to_string(),
            )),
        }
    }
}

fn exchange(mut stream: impl Read + Write, request: &str) -> Result<String, AdminError> {
    writeln!(stream, "{request}")?;
    stream.flush()?;
    let mut response = String::new();
    BufReader::new(stream).read_line(&mut response)?;
    Ok(response)
}

/// Response types for various admin commands.
pub mod responses {
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Deserialize, Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct ListEntry {
        pub command: String,
        pub description: String,
        #[serde(default)]
        pub fields: Vec<String>,
    }

    #[derive(Debug, Deserialize, Serialize)]
    pub struct ListResponse {
        pub list: Vec<ListEntry>,
    }

    #[derive(Debug, Deserialize)]
    pub struct GetSelfResponse {
        pub build_name: String,
        pub build_version: String,
        #[serde(rename = "address")]
        pub ip_address: String,
        pub subnet: String,
        pub routing_entries: u64,
        #[serde(rename = "key")]
        pub public_key: String,
    }

    #[derive(Debug, Deserialize)]
    pub struct PeerEntry {
        #[serde(default, rename = "remote")]
        pub uri: String,
        pub up: bool,
        #[serde(default)]
        pub inbound: bool,
        #[serde(default, rename = "address")]
        pub ip_address: String,
        #[serde(default, rename = "key")]
        pub public_key: String,
        #[serde(default)]
        pub port: u64,
        #[serde(default)]
        pub uptime: f64,
        #[serde(default)]
        pub latency: u64,
        #[serde(default, rename = "bytes_recvd")]
        pub rx_bytes: u64,
        #[serde(default, rename = "bytes_sent")]
        pub tx_bytes: u64,
        #[serde(default, rename = "rate_recvd")]
        pub rx_rate: u64,
        #[serde(default, rename = "rate_sent")]
        pub tx_rate: u64,
        #[serde(default)]
        pub priority: u64,
        #[serde(default)]
        pub cost: u64,
        #[serde(default)]
        pub last_error: String,
        #[serde(default)]
        pub last_error_time: f64,
    }

    #[derive(Debug, Deserialize)]
    pub struct GetPeersResponse {
        pub peers: Vec<PeerEntry>,
    }

    #[derive(Debug, Deserialize)]
    pub struct TreeEntry {
        #[serde(rename = "key")]
        pub public_key: String,
        #[serde(rename = "address")]
        pub ip_address: String,
        pub parent: String,
        pub sequence: u64,
    }

    #[derive(Debug, Deserialize)]
    pub struct GetTreeResponse {
        pub tree: Vec<TreeEntry>,
    }

    #[derive(Debug, Deserialize)]
    pub struct PathEntry {
        #[serde(rename = "key")]
        pub public_key: String,
        #[serde(rename = "address")]
        pub ip_address: String,
        pub path: Vec<u64>,
        pub sequence: u64,
    }

    #[derive(Debug, Deserialize)]
    pub struct GetPathsResponse {
        pub paths: Vec<PathEntry>,
    }

    #[derive(Debug, Deserialize)]
    pub struct SessionEntry {
        #[serde(rename = "key")]
        pub public_key: String,
        #[serde(rename = "address")]
        pub ip_address: String,
        pub uptime: f64,
        #[serde(default, rename = "bytes_recvd")]
        pub rx_bytes: u64,
        #[serde(default, rename = "bytes_sent")]
        pub tx_bytes: u64,
    }

    #[derive(Debug, Deserialize)]
    pub struct GetSessionsResponse {
        pub sessions: Vec<SessionEntry>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct MulticastInterface {
        pub name: String,
        pub address: String,
        pub beacon: bool,
        pub listen: bool,
        pub password: bool,
    }

    #[derive(Debug, Deserialize)]
    pub struct GetMulticastInterfacesResponse {
        #[serde(default, rename = "multicast_interfaces")]
        pub interfaces: Vec<MulticastInterface>,
    }

    #[derive(Debug, Deserialize)]
    pub struct GetTUNResponse {
        pub enabled: bool,
        #[serde(default)]
        pub name: String,
        #[serde(default)]
        pub mtu: u64,
    }
}
