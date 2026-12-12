//! Admin socket server for the Yggdrasil daemon.

use std::collections::HashMap;
use std::sync::Arc;

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use yggdrasil_link::Links;

use crate::Core;
use yggdrasil_routing::Router;

mod interfaces;
mod peers;
mod remote;
mod topology;
mod transport;

use crate::admin::responses::{ListEntry, ListResponse};
use serde_json::Value;

type Reply = Result<Value, String>;

fn body(data: impl Serialize) -> Reply {
    serde_json::to_value(data).map_err(|e| e.to_string())
}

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
#[derive(Deserialize)]
pub struct AdminRequest {
    #[serde(alias = "name", alias = "request")]
    pub name: String,
    #[serde(default)]
    pub arguments: Option<serde_json::Value>,
    #[serde(default)]
    pub keepalive: bool,
}

impl std::fmt::Debug for AdminRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminRequest")
            .field("name", &self.name)
            .field("keepalive", &self.keepalive)
            .finish_non_exhaustive()
    }
}

/// Admin socket response format.
#[derive(Serialize)]
pub struct AdminResponse {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub request: AdminRequestEcho,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response: Option<serde_json::Value>,
}

impl std::fmt::Debug for AdminResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminResponse")
            .field("status", &self.status)
            .field("request", &self.request)
            .finish_non_exhaustive()
    }
}

#[derive(Serialize)]
pub struct AdminRequestEcho {
    pub request: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arguments: Option<serde_json::Value>,
}

impl std::fmt::Debug for AdminRequestEcho {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminRequestEcho")
            .field("request", &self.request)
            .finish_non_exhaustive()
    }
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
    lifecycle: transport::Lifecycle,
}

impl AdminServer {
    /// Create a new admin server.
    pub fn new(listen_addr: &str, core: Arc<Core>) -> Self {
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
            lifecycle: transport::Lifecycle::default(),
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

        topology::register(self);
        peers::register(self);
        interfaces::register(self);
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
        body(ListResponse { list })
    }
}

#[cfg(test)]
mod tests;
