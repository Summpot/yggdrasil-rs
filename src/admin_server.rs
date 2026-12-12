//! Admin socket server for the Yggdrasil daemon.

use std::collections::HashMap;
use std::sync::Arc;

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::broadcast;
use yggdrasil_link::Links;
use yggdrasil_link::link::endpoint_for_log;

use crate::Core;
use crate::VERSION;
use yggdrasil_routing::Router;

mod remote;
mod transport;

use crate::admin::responses::{ListEntry, ListResponse};
use serde_json::Value;

type Reply = Result<Value, String>;

/// Admin server errors.
#[derive(Debug, Error)]
pub enum AdminServerError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid endpoint: {0}")]
    InvalidEndpoint(String),
    #[error("handler already exists: {0}")]
    HandlerExists(String),
    #[error("already started")]
    AlreadyStarted,
    #[error("not started")]
    NotStarted,
}

/// Admin socket request format.
#[derive(Debug, Deserialize)]
pub struct AdminRequest {
    #[serde(alias = "name", alias = "request")]
    pub name: String,
    #[serde(default)]
    pub arguments: Option<serde_json::Value>,
    #[serde(default)]
    pub keepalive: bool,
}

/// Admin socket response format.
#[derive(Debug, Serialize)]
pub struct AdminResponse {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub request: AdminRequestEcho,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response: Option<serde_json::Value>,
}

#[derive(Debug, Serialize)]
pub struct AdminRequestEcho {
    pub request: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arguments: Option<serde_json::Value>,
}

impl AdminResponse {
    fn new(request: AdminRequestEcho, result: Reply) -> Self {
        let (status, response, error) = match result {
            Ok(value) => ("success", Some(value), None),
            Err(error) => ("error", None, Some(error)),
        };
        Self {
            status: status.into(),
            request,
            response,
            error,
        }
    }
}

/// Handler function type.
pub type HandlerFn = Box<
    dyn Fn(Option<serde_json::Value>, &AdminContext) -> Result<serde_json::Value, String>
        + Send
        + Sync,
>;

/// Handler metadata.
struct Handler {
    description: String,
    args: Vec<String>,
    handler: Option<HandlerFn>,
}

/// Snapshot of a multicast interface for `getMulticastInterfaces`.
#[derive(Debug, Clone, Serialize)]
pub struct MulticastInterfaceState {
    pub name: String,
    pub address: String,
    pub beacon: bool,
    pub listen: bool,
    pub password: bool,
}

/// Context passed to handlers.
pub struct AdminContext {
    pub core: Arc<Core>,
    pub links: Option<Arc<Links>>,
    pub tun_name: Option<String>,
    pub tun_mtu: Option<u64>,
    pub tun_enabled: bool,
    pub router: Option<Arc<RwLock<Router>>>,
    pub multicast_interfaces: RwLock<Vec<MulticastInterfaceState>>,
}

/// Admin socket server.
pub struct AdminServer {
    listen_addr: String,
    handlers: RwLock<HashMap<String, Arc<Handler>>>,
    context: RwLock<AdminContext>,
    shutdown_tx: broadcast::Sender<()>,
    running: RwLock<bool>,
}

impl AdminServer {
    /// Create a new admin server.
    pub fn new(listen_addr: &str, core: Arc<Core>) -> Self {
        let (shutdown_tx, _) = broadcast::channel(1);
        Self {
            listen_addr: listen_addr.to_string(),
            handlers: RwLock::new(HashMap::new()),
            context: RwLock::new(AdminContext {
                core,
                links: None,
                tun_name: None,
                tun_mtu: None,
                tun_enabled: false,
                router: None,
                multicast_interfaces: RwLock::new(Vec::new()),
            }),
            shutdown_tx,
            running: RwLock::new(false),
        }
    }

    /// Set the links reference.
    pub fn set_links(&self, links: Arc<Links>) {
        self.context.write().links = Some(links);
    }

    /// Set TUN interface information.
    pub fn set_tun_info(&self, name: Option<String>, mtu: Option<u64>, enabled: bool) {
        let mut ctx = self.context.write();
        ctx.tun_name = name;
        ctx.tun_mtu = mtu;
        ctx.tun_enabled = enabled;
    }

    /// Attach the live router so getSelf/getTree/getPaths read tree state.
    pub fn set_router(&self, router: Arc<RwLock<Router>>) {
        self.context.write().router = Some(router);
    }

    /// Replace the multicast interface snapshot used by getMulticastInterfaces.
    pub fn set_multicast_interfaces(&self, ifaces: Vec<MulticastInterfaceState>) {
        *self.context.read().multicast_interfaces.write() = ifaces;
    }

    /// Add a handler.
    pub fn add_handler<F>(&self, name: &str, description: &str, args: Vec<&str>, handler: F)
    where
        F: Fn(Option<serde_json::Value>, &AdminContext) -> Result<serde_json::Value, String>
            + Send
            + Sync
            + 'static,
    {
        self.register(name, description, args, Some(Box::new(handler)));
    }

    fn register(&self, name: &str, description: &str, args: Vec<&str>, handler: Option<HandlerFn>) {
        self.handlers.write().insert(
            name.to_lowercase(),
            Arc::new(Handler {
                description: description.to_string(),
                args: args.into_iter().map(str::to_owned).collect(),
                handler,
            }),
        );
    }

    /// Setup default admin handlers.
    pub fn setup_handlers(&self) {
        // Reserved commands work before setup. Only their help is registered.
        self.register("list", "List available commands", vec![], None);
        for (name, description, _) in remote::QUERIES {
            self.register(name, description, vec!["key"], None);
        }

        // getSelf - Get self info
        self.add_handler(
            "getSelf",
            "Show details about this node",
            vec![],
            |_, ctx| {
                let core = &ctx.core;
                let routing_entries = ctx
                    .router
                    .as_ref()
                    .map(|r| r.read().routing_entry_count())
                    .unwrap_or(0);
                Ok(serde_json::json!({
                    "build_name": "yggdrasil",
                    "build_version": VERSION,
                    "key": hex::encode(core.public_key().as_bytes()),
                    "address": core.address().to_string(),
                    "subnet": format!("{}/64", core.subnet()),
                    "routing_entries": routing_entries,
                }))
            },
        );

        // getPeers - Get connected peers
        self.add_handler(
            "getPeers",
            "Show directly connected peers",
            vec!["sort"],
            |args, ctx| {
                let sort = args
                    .as_ref()
                    .and_then(|v| v.get("sort"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("");
                Ok(serde_json::json!({
                    "peers": collect_peers(ctx, sort)
                }))
            },
        );

        // getTree - Get spanning tree
        self.add_handler("getTree", "Show known Tree entries", vec![], |_, ctx| {
            let tree = ctx
                .router
                .as_ref()
                .map(|r| {
                    let router = r.read();
                    let mut entries: Vec<_> = router
                        .tree_entries()
                        .into_iter()
                        .map(|(key, parent, sequence)| {
                            let address = yggdrasil_address::addr_for_key(&key)
                                .map(|a| a.to_string())
                                .unwrap_or_default();
                            serde_json::json!({
                                "address": address,
                                "key": hex::encode(key.as_bytes()),
                                "parent": hex::encode(parent.as_bytes()),
                                "sequence": sequence,
                            })
                        })
                        .collect();
                    entries.sort_by(|a, b| {
                        a.get("key")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .cmp(b.get("key").and_then(|v| v.as_str()).unwrap_or(""))
                    });
                    entries
                })
                .unwrap_or_default();

            Ok(serde_json::json!({
                "tree": tree
            }))
        });

        // getPaths - Get known paths
        self.add_handler(
            "getPaths",
            "Show established paths through this node",
            vec![],
            |_, ctx| {
                let paths = ctx
                    .router
                    .as_ref()
                    .map(|r| {
                        let router = r.read();
                        let mut entries: Vec<_> = router
                            .path_entries()
                            .into_iter()
                            .map(|(key, path, sequence)| {
                                let address = yggdrasil_address::addr_for_key(&key)
                                    .map(|a| a.to_string())
                                    .unwrap_or_default();
                                serde_json::json!({
                                    "address": address,
                                    "key": hex::encode(key.as_bytes()),
                                    "path": path,
                                    "sequence": sequence,
                                })
                            })
                            .collect();
                        entries.sort_by(|a, b| {
                            a.get("key")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .cmp(b.get("key").and_then(|v| v.as_str()).unwrap_or(""))
                        });
                        entries
                    })
                    .unwrap_or_default();

                Ok(serde_json::json!({
                    "paths": paths
                }))
            },
        );

        // getSessions - Get active sessions
        self.add_handler(
            "getSessions",
            "Show established traffic sessions with remote nodes",
            vec![],
            |_, ctx| {
                let sessions = ctx
                    .core
                    .sessions()
                    .list_sessions()
                    .into_iter()
                    .map(|session| {
                        let ip_address = yggdrasil_address::addr_for_key(&session.peer)
                            .map(|a| a.to_string())
                            .unwrap_or_default();

                        serde_json::json!({
                            "key": hex::encode(session.peer.as_bytes()),
                            "address": ip_address,
                            "uptime": session.since.elapsed().as_secs_f64(),
                            "bytes_recvd": session.rx_bytes,
                            "bytes_sent": session.tx_bytes,
                        })
                    })
                    .collect::<Vec<_>>();

                Ok(serde_json::json!({
                    "sessions": sessions
                }))
            },
        );

        // getTUN - Get TUN info
        self.add_handler("getTUN", "Show TUN interface status", vec![], |_, ctx| {
            Ok(serde_json::json!({
                "enabled": ctx.tun_enabled,
                "name": ctx.tun_name.clone().unwrap_or_default(),
                "mtu": ctx.tun_mtu.unwrap_or(0),
            }))
        });

        self.add_handler(
            "getMulticastInterfaces",
            "Show which interfaces multicast is enabled on",
            vec![],
            |_, ctx| {
                let mut ifaces = ctx.multicast_interfaces.read().clone();
                ifaces.sort_by(|a, b| a.name.cmp(&b.name));
                Ok(serde_json::json!({
                    "multicast_interfaces": ifaces,
                }))
            },
        );

        // addPeer - Add a peer
        self.add_handler(
            "addPeer",
            "Add a peer to the peer list",
            vec!["uri", "interface"],
            |args, ctx| {
                let uri = args
                    .as_ref()
                    .and_then(|v| v.get("uri"))
                    .and_then(|u| u.as_str())
                    .ok_or("uri required")?
                    .to_string();
                if uri.trim().is_empty() {
                    return Err("uri required".to_string());
                }
                let interface = args
                    .as_ref()
                    .and_then(|v| v.get("interface"))
                    .and_then(|u| u.as_str())
                    .unwrap_or("")
                    .to_string();

                if let Some(links) = &ctx.links {
                    links.spawn_persistent_peer(uri.clone(), interface.clone());
                } else {
                    return Err("links manager not initialised".to_string());
                }

                tracing::info!(uri = %endpoint_for_log(&uri), interface = interface, "Adding peer");
                Ok(serde_json::json!({}))
            },
        );

        // removePeer - Remove a peer
        self.add_handler(
            "removePeer",
            "Remove a peer from the peer list",
            vec!["uri", "interface"],
            |args, ctx| {
                let uri = args
                    .as_ref()
                    .and_then(|v| v.get("uri"))
                    .and_then(|u| u.as_str())
                    .ok_or("uri required")?
                    .to_string();

                if let Some(links) = &ctx.links {
                    let removed = links
                        .disconnect(&uri)
                        .map_err(|e| format!("failed to remove peer: {}", e))?;
                    if !removed {
                        return Err("peer not found".to_string());
                    }
                } else {
                    return Err("links manager not initialised".to_string());
                }

                tracing::info!(uri = %endpoint_for_log(&uri), "Removing peer");
                Ok(serde_json::json!({}))
            },
        );
    }

    /// Get a list of handlers for the list command.
    pub fn get_handler_list(&self) -> Vec<(String, String, Vec<String>)> {
        let handlers = self.handlers.read();
        let mut list: Vec<_> = handlers
            .iter()
            .map(|(name, h)| (name.clone(), h.description.clone(), h.args.clone()))
            .collect();
        list.sort_by(|a, b| a.0.cmp(&b.0));
        list
    }

    /// Handle a request.
    pub async fn handle_request(&self, request: &AdminRequest) -> AdminResponse {
        let echo = AdminRequestEcho {
            request: request.name.clone(),
            arguments: request.arguments.clone().filter(|v| !v.is_null()),
        };
        let name = request.name.to_lowercase();
        let result = if name == "list" {
            self.list()
        } else if let Some((_, _, query)) = remote::QUERIES.iter().find(|(cmd, _, _)| *cmd == name)
        {
            let core = self.context.read().core.clone();
            remote::handle(&core, *query, echo.arguments.as_ref()).await
        } else {
            // A handler can register another handler. Drop the catalog lock
            // before invoking user code.
            let handler = self.handlers.read().get(&name).cloned();
            match handler.as_ref().and_then(|h| h.handler.as_ref()) {
                Some(run) => run(echo.arguments.clone(), &self.context.read()),
                None => Err(format!(
                    "Unknown action '{}', try 'list' for help",
                    request.name
                )),
            }
        };
        AdminResponse::new(echo, result)
    }

    fn list(&self) -> Reply {
        let list = self
            .get_handler_list()
            .into_iter()
            .map(|(command, description, fields)| ListEntry {
                command,
                description,
                fields,
            })
            .collect();
        serde_json::to_value(ListResponse { list }).map_err(|e| e.to_string())
    }
}

fn collect_peers(ctx: &AdminContext, sort: &str) -> Vec<serde_json::Value> {
    #[derive(Clone)]
    struct SortKey {
        inbound: bool,
        public_key: String,
        priority: u64,
        cost: u64,
        uptime: f64,
    }

    let mut peers: Vec<(SortKey, serde_json::Value)> = ctx
        .links
        .as_ref()
        .map(|links| {
            links
                .get_links()
                .into_iter()
                .map(|link| {
                    let uptime = link.info.established.elapsed().as_secs_f64();
                    let last_error = link.info.last_error.clone().unwrap_or_default();
                    let last_error_time = link
                        .info
                        .last_error_time
                        .map(|t| t.elapsed().as_secs_f64())
                        .unwrap_or(0.0);
                    let public_key = hex::encode(link.info.remote_key.as_bytes());
                    let cost = link.rtt_us;
                    let inbound = !link.info.outbound;
                    let priority = link.info.priority as u64;

                    let mut map = serde_json::Map::new();
                    map.insert(
                        "remote".to_string(),
                        serde_json::Value::String(link.info.uri.clone()),
                    );
                    map.insert(
                        "key".to_string(),
                        serde_json::Value::String(public_key.clone()),
                    );
                    map.insert(
                        "address".to_string(),
                        serde_json::Value::String(link.info.remote_addr_v6.clone()),
                    );
                    map.insert("port".to_string(), serde_json::json!(link.info.peer_port));
                    map.insert("up".to_string(), serde_json::json!(link.alive));
                    map.insert("inbound".to_string(), serde_json::json!(inbound));
                    map.insert("uptime".to_string(), serde_json::json!(uptime));
                    map.insert("latency".to_string(), serde_json::json!(link.rtt_us));
                    map.insert("bytes_recvd".to_string(), serde_json::json!(link.rx_bytes));
                    map.insert("bytes_sent".to_string(), serde_json::json!(link.tx_bytes));
                    map.insert("rate_recvd".to_string(), serde_json::json!(link.rx_rate));
                    map.insert("rate_sent".to_string(), serde_json::json!(link.tx_rate));
                    map.insert("priority".to_string(), serde_json::json!(priority));
                    map.insert("cost".to_string(), serde_json::json!(cost));
                    if !last_error.is_empty() {
                        map.insert(
                            "last_error".to_string(),
                            serde_json::Value::String(last_error),
                        );
                        map.insert(
                            "last_error_time".to_string(),
                            serde_json::json!(last_error_time),
                        );
                    }

                    (
                        SortKey {
                            inbound,
                            public_key,
                            priority,
                            cost,
                            uptime,
                        },
                        serde_json::Value::Object(map),
                    )
                })
                .collect()
        })
        .unwrap_or_default();

    match sort.to_ascii_lowercase().as_str() {
        "uptime" => peers.sort_by(|a, b| {
            a.0.uptime
                .partial_cmp(&b.0.uptime)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.public_key.cmp(&b.0.public_key))
                .then_with(|| a.0.priority.cmp(&b.0.priority))
                .then_with(|| a.0.cost.cmp(&b.0.cost))
        }),
        "cost" => peers.sort_by(|a, b| {
            a.0.cost
                .cmp(&b.0.cost)
                .then_with(|| a.0.public_key.cmp(&b.0.public_key))
                .then_with(|| a.0.priority.cmp(&b.0.priority))
                .then_with(|| {
                    a.0.uptime
                        .partial_cmp(&b.0.uptime)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
        }),
        _ => peers.sort_by(|a, b| {
            a.0.inbound
                .cmp(&b.0.inbound)
                .then_with(|| a.0.public_key.cmp(&b.0.public_key))
                .then_with(|| a.0.priority.cmp(&b.0.priority))
                .then_with(|| a.0.cost.cmp(&b.0.cost))
                .then_with(|| {
                    a.0.uptime
                        .partial_cmp(&b.0.uptime)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
        }),
    }

    peers.into_iter().map(|(_, v)| v).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use yggdrasil_types::PrivateKey;

    fn server_with_core() -> (AdminServer, Arc<crate::Core>) {
        let core = Arc::new(crate::Core::with_private_key(PrivateKey::generate()).unwrap());
        let server = AdminServer::new("none", Arc::clone(&core));
        server.setup_handlers();
        (server, core)
    }

    fn assert_go_names(body: &serde_json::Value) {
        let text = body.to_string();
        assert!(
            !text.contains("publicKey"),
            "old camelCase publicKey present: {text}"
        );
        assert!(
            !text.contains("ipAddress"),
            "old camelCase ipAddress present: {text}"
        );
        assert!(!text.contains("\"URI\""), "old URI present: {text}");
        assert!(!text.contains("RXBytes"), "old RXBytes present: {text}");
        assert!(!text.contains("buildName"), "old buildName present: {text}");
    }

    async fn req(
        server: &AdminServer,
        name: &str,
        args: Option<serde_json::Value>,
    ) -> serde_json::Value {
        let response = server
            .handle_request(&AdminRequest {
                name: name.to_string(),
                arguments: args,
                keepalive: false,
            })
            .await;
        assert_eq!(
            response.status, "success",
            "{:?} {:?}",
            name, response.error
        );
        response.response.expect("response body")
    }

    #[tokio::test]
    async fn get_nodeinfo_local() {
        let (server, core) = server_with_core();
        let request = AdminRequest {
            name: "getNodeInfo".to_string(),
            arguments: None,
            keepalive: false,
        };
        let response = server.handle_request(&request).await;
        assert_eq!(response.status, "success");
        let body = response.response.unwrap();
        let hex_key = hex::encode(core.public_key().as_bytes());
        assert!(
            body.get(&hex_key).is_some(),
            "local nodeinfo keyed by hex public key, got {body}"
        );
        assert!(body.get("self").is_none());
    }

    #[tokio::test]
    async fn admin_json_uses_go_field_names() {
        let (server, core) = server_with_core();
        server.set_tun_info(Some("ygg0".into()), Some(1280), true);
        server.set_multicast_interfaces(vec![MulticastInterfaceState {
            name: "eth0".into(),
            address: "[fe80::1]:9001".into(),
            beacon: true,
            listen: true,
            password: false,
        }]);

        let self_body = req(&server, "getSelf", None).await;
        assert_go_names(&self_body);
        assert!(self_body.get("key").is_some());
        assert!(self_body.get("address").is_some());
        assert!(self_body.get("build_name").is_some());
        assert!(self_body.get("build_version").is_some());
        assert!(self_body.get("routing_entries").is_some());
        let parsed: crate::admin::responses::GetSelfResponse =
            serde_json::from_value(self_body.clone()).unwrap();
        assert_eq!(parsed.public_key, hex::encode(core.public_key().as_bytes()));

        let peers = req(&server, "getPeers", None).await;
        assert_go_names(&peers);
        assert!(peers.get("peers").is_some());
        let _: crate::admin::responses::GetPeersResponse = serde_json::from_value(peers).unwrap();

        let tree = req(&server, "getTree", None).await;
        assert_go_names(&tree);
        assert!(tree.get("tree").is_some());
        let _: crate::admin::responses::GetTreeResponse = serde_json::from_value(tree).unwrap();

        let paths = req(&server, "getPaths", None).await;
        assert_go_names(&paths);
        assert!(paths.get("paths").is_some());
        let _: crate::admin::responses::GetPathsResponse = serde_json::from_value(paths).unwrap();

        let sessions = req(&server, "getSessions", None).await;
        assert_go_names(&sessions);
        assert!(sessions.get("sessions").is_some());
        let _: crate::admin::responses::GetSessionsResponse =
            serde_json::from_value(sessions).unwrap();

        let tun = req(&server, "getTUN", None).await;
        assert_go_names(&tun);
        assert_eq!(tun["mtu"], 1280);
        assert_eq!(tun["enabled"], true);
        let _: crate::admin::responses::GetTUNResponse = serde_json::from_value(tun).unwrap();

        let nodeinfo = req(&server, "getNodeInfo", None).await;
        assert_go_names(&nodeinfo);
        let hex_key = hex::encode(core.public_key().as_bytes());
        assert!(nodeinfo.get(&hex_key).is_some());

        let mc = req(&server, "getMulticastInterfaces", None).await;
        assert_go_names(&mc);
        assert_eq!(mc["multicast_interfaces"][0]["name"], "eth0");
        let _: crate::admin::responses::GetMulticastInterfacesResponse =
            serde_json::from_value(mc).unwrap();
    }

    #[tokio::test]
    async fn get_tree_and_paths_come_from_router_state() {
        let (server, core) = server_with_core();
        let mut router = Router::new(
            core.private_key().clone(),
            yggdrasil_routing::RouterConfig::default(),
            Arc::new(yggdrasil_routing::DefaultCallbacks),
        );
        assert!(router.become_root());
        let dest = yggdrasil_types::PublicKey::from([0xABu8; 32]);
        router.install_path(dest, vec![7, 8, 9], 42);
        let entries = router.routing_entry_count();
        assert!(entries >= 1);
        server.set_router(Arc::new(RwLock::new(router)));

        let self_body = req(&server, "getSelf", None).await;
        assert_eq!(self_body["routing_entries"], entries);

        let tree = req(&server, "getTree", None).await;
        let tree_arr = tree["tree"].as_array().expect("tree array");
        assert!(!tree_arr.is_empty());
        let hex_key = hex::encode(core.public_key().as_bytes());
        let ours = tree_arr
            .iter()
            .find(|e| e["key"] == hex_key)
            .expect("self in tree");
        assert_eq!(ours["parent"], hex_key);
        assert!(ours["sequence"].as_u64().unwrap() >= 1);
        assert!(ours.get("path").is_none());

        let paths = req(&server, "getPaths", None).await;
        let paths_arr = paths["paths"].as_array().expect("paths array");
        let dest_hex = hex::encode(dest.as_bytes());
        let entry = paths_arr
            .iter()
            .find(|e| e["key"] == dest_hex)
            .expect("installed path");
        assert_eq!(entry["path"], serde_json::json!([7, 8, 9]));
        assert_eq!(entry["sequence"], 42);
    }

    #[tokio::test]
    async fn get_peers_includes_down_persistent_and_rates() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (server, _core) = server_with_core();
        let (links, _rx) = Links::new(yggdrasil_types::PrivateKey::generate());
        let links = Arc::new(links);
        links.start().await.unwrap();
        links.spawn_persistent_peer("tcp://127.0.0.1:1".to_string(), String::new());
        let mut down = None;
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let summaries = links.get_links();
            if let Some(s) = summaries.iter().find(|s| !s.alive) {
                if s.info.last_error.is_some() {
                    down = Some(s.clone());
                    break;
                }
            }
        }
        let down = down.expect("down persistent peer with last_error");
        server.set_links(Arc::clone(&links));
        let peers = req(&server, "getPeers", None).await;
        let arr = peers["peers"].as_array().unwrap();
        let peer = arr
            .iter()
            .find(|p| p["remote"] == down.info.uri)
            .expect("down peer in getPeers");
        assert_eq!(peer["up"], false);
        assert!(
            peer.get("last_error")
                .and_then(|v| v.as_str())
                .map(|s| !s.is_empty())
                .unwrap_or(false),
            "last_error: {peer}"
        );

        // Live link for rate proof.
        let (other, mut other_rx) = Links::new(yggdrasil_types::PrivateKey::generate());
        let other = Arc::new(other);
        other.start().await.unwrap();
        let port = links.listen_uri("tcp://127.0.0.1:0").await.unwrap();
        let connect = format!("tcp://127.0.0.1:{port}");
        other
            .connect_uri(&connect, "", yggdrasil_link::LinkType::Persistent, 0, &[])
            .await
            .expect("connect");
        let _ = tokio::time::timeout(Duration::from_secs(5), other_rx.recv())
            .await
            .expect("event");
        links.add_test_bytes(12_000, 24_000);
        links.force_tick_rates();
        let peers = req(&server, "getPeers", None).await;
        let live = peers["peers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["up"] == true)
            .expect("live peer");
        assert!(
            live["rate_recvd"].as_u64().unwrap() > 0 || live["rate_sent"].as_u64().unwrap() > 0,
            "rates should change after traffic: {live}"
        );
        other.stop();
        links.stop();
    }

    #[tokio::test]
    async fn debug_remote_get_self_peers_tree_use_session_proto() {
        let (server, core) = server_with_core();
        core.set_debug_sources(
            Arc::new(|| serde_json::json!({"key": "local", "routing_entries": "1"})),
            Arc::new(|| Vec::new()),
            Arc::new(|| Vec::new()),
        );
        let remote_key = yggdrasil_types::PrivateKey::generate().public_key();
        let core_cb = Arc::clone(&core);
        core.set_session_send(Arc::new(move |key, payload| {
            assert_eq!(payload[0], crate::proto::SESSION_PROTO);
            assert_eq!(payload[1], crate::proto::PROTO_DEBUG);
            let dtype = payload[2];
            match dtype {
                crate::proto::DEBUG_GET_SELF_REQUEST => {
                    let json = serde_json::to_vec(&serde_json::json!({"key": "remote"})).unwrap();
                    let mut proto = vec![
                        crate::proto::PROTO_DEBUG,
                        crate::proto::DEBUG_GET_SELF_RESPONSE,
                    ];
                    proto.extend_from_slice(&json);
                    let _ = core_cb.handle_session_proto(&key, &proto);
                }
                crate::proto::DEBUG_GET_PEERS_REQUEST => {
                    let mut proto = vec![
                        crate::proto::PROTO_DEBUG,
                        crate::proto::DEBUG_GET_PEERS_RESPONSE,
                    ];
                    proto.extend_from_slice(key.as_bytes());
                    let _ = core_cb.handle_session_proto(&key, &proto);
                }
                crate::proto::DEBUG_GET_TREE_REQUEST => {
                    let mut proto = vec![
                        crate::proto::PROTO_DEBUG,
                        crate::proto::DEBUG_GET_TREE_RESPONSE,
                    ];
                    proto.extend_from_slice(&[0x11u8; 32]);
                    let _ = core_cb.handle_session_proto(&key, &proto);
                }
                _ => panic!("unexpected debug type {dtype}"),
            }
        }));
        let hex_key = hex::encode(remote_key.as_bytes());
        let args = Some(serde_json::json!({ "key": hex_key }));
        let self_body = req(&server, "debug_remoteGetSelf", args.clone()).await;
        let ip = yggdrasil_address::addr_for_key(&remote_key)
            .map(|a| a.to_string())
            .unwrap();
        assert_eq!(self_body[ip.as_str()]["key"], "remote");

        let peers_body = req(&server, "debug_remoteGetPeers", args.clone()).await;
        assert!(peers_body[ip.as_str()]["keys"].as_array().unwrap().len() == 1);

        let tree_body = req(&server, "debug_remoteGetTree", args).await;
        assert_eq!(tree_body[ip.as_str()]["keys"][0], hex::encode([0x11u8; 32]));
    }

    #[tokio::test]
    async fn get_nodeinfo_remote_key_times_out() {
        let (server, _core) = server_with_core();
        let remote = hex::encode(PrivateKey::generate().public_key().as_bytes());
        let request = AdminRequest {
            name: "getNodeInfo".to_string(),
            arguments: Some(serde_json::json!({ "key": remote })),
            keepalive: false,
        };
        let started = std::time::Instant::now();
        let response = server.handle_request(&request).await;
        assert_eq!(response.status, "error");
        let err = response.error.unwrap();
        assert!(err.contains("timed out waiting for response"), "{err}");
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_secs(5) && elapsed < Duration::from_secs(8),
            "timeout was {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn get_nodeinfo_remote_roundtrip_via_send_callback() {
        let (server, core) = server_with_core();
        let remote_key = PrivateKey::generate().public_key();
        let core_cb = Arc::clone(&core);
        core.set_session_send(Arc::new(move |key, payload| {
            assert_eq!(
                payload,
                vec![
                    crate::proto::SESSION_PROTO,
                    crate::proto::PROTO_NODEINFO_REQUEST
                ]
            );
            let json = serde_json::to_vec(&serde_json::json!({"name": "remote"})).unwrap();
            let mut proto = vec![crate::proto::PROTO_NODEINFO_RESPONSE];
            proto.extend_from_slice(&json);
            let _ = core_cb.handle_session_proto(&key, &proto);
        }));
        let request = AdminRequest {
            name: "getNodeInfo".to_string(),
            arguments: Some(serde_json::json!({
                "key": hex::encode(remote_key.as_bytes())
            })),
            keepalive: false,
        };
        let response = server.handle_request(&request).await;
        assert_eq!(response.status, "success", "{:?}", response.error);
        let body = response.response.unwrap();
        let hex_key = hex::encode(remote_key.as_bytes());
        assert_eq!(body[hex_key]["name"], "remote");
    }
}
