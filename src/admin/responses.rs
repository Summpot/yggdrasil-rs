use serde::{Deserialize, Serialize};

mod peers;
pub use peers::{GetPeersResponse, PeerEntry};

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

#[derive(Debug, Deserialize, Serialize)]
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

#[derive(Debug, Deserialize, Serialize)]
pub struct TreeEntry {
    #[serde(rename = "key")]
    pub public_key: String,
    #[serde(rename = "address")]
    pub ip_address: String,
    pub parent: String,
    pub sequence: u64,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct GetTreeResponse {
    pub tree: Vec<TreeEntry>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct PathEntry {
    #[serde(rename = "key")]
    pub public_key: String,
    #[serde(rename = "address")]
    pub ip_address: String,
    pub path: Vec<u64>,
    pub sequence: u64,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct GetPathsResponse {
    pub paths: Vec<PathEntry>,
}

#[derive(Debug, Deserialize, Serialize)]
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

#[derive(Debug, Deserialize, Serialize)]
pub struct GetSessionsResponse {
    pub sessions: Vec<SessionEntry>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MulticastInterface {
    pub name: String,
    pub address: String,
    pub beacon: bool,
    pub listen: bool,
    pub password: bool,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct GetMulticastInterfacesResponse {
    #[serde(default, rename = "multicast_interfaces")]
    pub interfaces: Vec<MulticastInterface>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct GetTUNResponse {
    pub enabled: bool,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub mtu: u64,
}
