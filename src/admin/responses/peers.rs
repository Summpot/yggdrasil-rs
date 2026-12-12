use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize)]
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

impl std::fmt::Debug for PeerEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerEntry")
            .field("public_key", &self.public_key)
            .field("up", &self.up)
            .field("inbound", &self.inbound)
            .field("port", &self.port)
            .field("priority", &self.priority)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct GetPeersResponse {
    pub peers: Vec<PeerEntry>,
}

impl GetPeersResponse {
    /// On the wire, error details are a pair. The client also accepts
    /// legacy responses with either field missing.
    pub(crate) fn into_body(self) -> Result<serde_json::Value, String> {
        let mut body = serde_json::to_value(&self).map_err(|e| e.to_string())?;
        if let Some(rows) = body["peers"].as_array_mut() {
            for (peer, row) in self.peers.iter().zip(rows) {
                if peer.last_error.is_empty() {
                    if let Some(fields) = row.as_object_mut() {
                        fields.remove("last_error");
                        fields.remove("last_error_time");
                    }
                }
            }
        }
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn optional_error_fields_travel_together_even_at_zero_elapsed_time() {
        let response: GetPeersResponse = serde_json::from_value(json!({"peers":[
            {"up":false, "last_error":"offline"},
            {"up":true, "last_error_time":0.5},
        ]}))
        .unwrap();
        let body = response.into_body().unwrap();
        let rows = &body["peers"];
        assert_eq!(rows[0]["last_error"], "offline");
        assert_eq!(rows[0]["last_error_time"], 0.0);
        assert!(rows[1].get("last_error").is_none());
        assert!(rows[1].get("last_error_time").is_none());
    }
}
