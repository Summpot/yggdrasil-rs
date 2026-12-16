//! One startup publishes one complete transport identity. Listener sockets,
//! names and tasks belong to that generation and retire together.
use std::net::{SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::task::{Context, Poll};

use async_trait::async_trait;
use futures::Stream;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tracing::info;

use super::Links;
use super::admission::Admission;
use crate::LinkError;
use crate::tls::create_server_config;

pub(super) struct Server {
    pub(super) identity: Arc<TlsIdentity>,
    listeners: Vec<Listener>,
}

pub(super) struct TlsIdentity {
    pub(super) cert: CertificateDer<'static>,
    pub(super) key: PrivateKeyDer<'static>,
    pub(super) acceptor: TlsAcceptor,
}

pub(super) struct ListenerName {
    alias: String,
    factory: Option<Arc<()>>,
}

impl ListenerName {
    pub(super) fn direct(alias: &str) -> Self {
        Self {
            alias: alias.to_owned(),
            factory: None,
        }
    }
}

/// A stream socket belongs to both the registration and the accept loop.
/// Dropping either owner closes it, even if the other runtime is parked.
/// The lock protects a single non-blocking poll, never an await or handshake.
struct Socket<L>(Arc<parking_lot::Mutex<Option<L>>>);

impl<L> Drop for Socket<L> {
    fn drop(&mut self) {
        self.0.lock().take();
    }
}

#[derive(Default)]
pub(super) struct Binding {
    addr: Option<SocketAddr>,
    _socket: Option<Box<dyn Send + Sync>>,
}

impl Binding {
    pub(super) fn stream<L, T>(
        addr: Option<SocketAddr>,
        listener: L,
        poll_accept: impl Fn(&L, &mut Context<'_>) -> Poll<std::io::Result<T>>,
    ) -> (Self, impl Stream<Item = std::io::Result<T>>)
    where
        L: Send + 'static,
    {
        let shared = Arc::new(parking_lot::Mutex::new(Some(listener)));
        let socket = Socket(Arc::clone(&shared));
        let incoming = futures::stream::poll_fn(move |cx| {
            let guard = socket.0.lock();
            match guard.as_ref() {
                Some(listener) => poll_accept(listener, cx).map(Some),
                None => Poll::Ready(None),
            }
        });
        (
            Self {
                addr,
                _socket: Some(Box::new(Socket(shared))),
            },
            incoming,
        )
    }

    // QUIC shares the UDP endpoint with established connections. Retiring
    // its accept loop must not shut down those connections.
    pub(super) fn quic(addr: SocketAddr) -> Self {
        Self {
            addr: Some(addr),
            _socket: None,
        }
    }
}

struct Listener {
    name: ListenerName,
    binding: Binding,
    aliases: Vec<String>,
    task: JoinHandle<()>,
}

impl Listener {
    fn aliases(&self) -> impl Iterator<Item = &String> {
        std::iter::once(&self.name.alias)
            .chain(&self.aliases)
            .filter(|s| !s.is_empty())
    }
}

impl Server {
    pub(super) fn owns_listener(&self, id: tokio::task::Id) -> bool {
        self.listeners
            .iter()
            .any(|l| l.task.id() == id && !l.task.is_finished())
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Links {
    /// Start the links manager.
    pub async fn start(&self) -> Result<(), LinkError> {
        let mut server = self.server.write();
        if server.is_some() {
            return Err(LinkError::Protocol("already started".to_string()));
        }
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (cert, key) = generate_self_signed_cert()?;
        let acceptor = TlsAcceptor::from(create_server_config(cert.clone(), key.clone_key())?);
        *server = Some(Server {
            identity: Arc::new(TlsIdentity {
                cert,
                key,
                acceptor,
            }),
            listeners: Vec::new(),
        });
        drop(server);
        info!("Links manager started");
        Ok(())
    }

    /// Stop the links manager.
    pub fn stop(&self) {
        let mut server = self.server.write();
        server.take();
        self.links.write().clear();
        drop(server);
        info!("Links manager stopped");
    }

    /// Check if the manager is running.
    pub fn is_running(&self) -> bool {
        self.server.read().is_some()
    }

    pub(super) fn identity(&self) -> Result<Arc<TlsIdentity>, LinkError> {
        self.server
            .read()
            .as_ref()
            .map(|server| Arc::clone(&server.identity))
            .ok_or_else(|| LinkError::Protocol("not started".into()))
    }

    pub(super) fn register_listener<F>(
        &self,
        admission: Admission<'static>,
        binding: Binding,
        name: ListenerName,
        aliases: &[&str],
        accept: impl FnOnce(Admission<'static>) -> F + Send + 'static,
    ) -> Result<(), LinkError>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let mut server = self.server.write();
        // A stop/restart could have happened while bind was pending.
        let server = server
            .as_mut()
            .filter(|server| Arc::ptr_eq(&server.identity, &admission.identity))
            .ok_or_else(|| LinkError::Protocol("not started".into()))?;
        server.listeners.retain(|l| !l.task.is_finished());
        server.listeners.push(Listener {
            binding,
            name,
            aliases: aliases.iter().map(|s| (*s).to_owned()).collect(),
            task: tokio::spawn(
                async move { accept(admission.for_listener(tokio::task::id())).await },
            ),
        });
        Ok(())
    }

    /// Get listener addresses.
    pub fn get_listeners(&self) -> Vec<SocketAddr> {
        self.server
            .read()
            .iter()
            .flat_map(|s| &s.listeners)
            .filter(|l| !l.task.is_finished())
            .filter_map(|l| l.binding.addr)
            .collect()
    }

    /// Stop by original URI, bound address, or multicast interface name.
    /// Match full names before considering legacy prefixes.
    pub fn stop_listener(&self, key: &str) -> bool {
        self.retire_listeners(key, None)
    }

    fn retire_listeners(&self, key: &str, factory: Option<&Arc<()>>) -> bool {
        let mut guard = self.server.write();
        let Some(server) = guard.as_mut() else {
            return false;
        };
        let suffix = format!("|{key}");
        let exact = |l: &Listener| match factory {
            // A factory owns only its own interface. User aliases may end in
            // the same text, even when they denote an unrelated transport.
            Some(owner) => {
                l.name.alias == key
                    && l.name
                        .factory
                        .as_ref()
                        .is_some_and(|id| Arc::ptr_eq(id, owner))
            }
            None => l.aliases().any(|a| a == key || a.ends_with(&suffix)),
        };
        let prefix = factory.is_none() && !server.listeners.iter().any(exact);
        let before = server.listeners.len();
        server
            .listeners
            .retain(|l| !(exact(l) || prefix && l.aliases().any(|a| a.starts_with(key))));
        before != server.listeners.len()
    }
}

/// Generate a self-signed certificate for TLS.
fn generate_self_signed_cert()
-> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), LinkError> {
    use rcgen::{CertificateParams, KeyPair};

    // This ECDSA key only encrypts the transport. The peer handshake
    // authenticates node identity using the configured Ed25519 key.
    let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| LinkError::Tls(format!("failed to generate key pair: {}", e)))?;

    let mut params = CertificateParams::new(vec!["yggdrasil".to_string()])
        .map_err(|e| LinkError::Tls(format!("failed to create cert params: {}", e)))?;

    // Set a reasonable validity period
    params.not_before = time::OffsetDateTime::now_utc();
    params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(365 * 10);

    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| LinkError::Tls(format!("failed to generate certificate: {}", e)))?;

    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der()),
    );

    Ok((cert_der, key_der))
}

/// Wrapper that implements the ListenerFactory trait for Links.
/// This allows the multicast module to create TLS listeners via the Links manager.
pub struct LinksListenerFactory {
    links: Arc<Links>,
    id: Arc<()>,
}

impl LinksListenerFactory {
    /// Create a new listener factory wrapping the Links manager.
    pub fn new(links: Arc<Links>) -> Self {
        Self {
            links,
            id: Arc::new(()),
        }
    }
}

#[async_trait]
impl yggdrasil_types::discovery::ListenerFactory for LinksListenerFactory {
    async fn listen(
        &self,
        addr: SocketAddrV6,
        interface: &str,
        password: &[u8],
        _priority: u8,
    ) -> Result<u16, Box<dyn std::error::Error + Send + Sync>> {
        let name = ListenerName {
            alias: interface.to_owned(),
            factory: Some(Arc::clone(&self.id)),
        };
        let port = self
            .links
            .listen_tls(SocketAddr::V6(addr), name, password)
            .await?;
        Ok(port)
    }

    async fn stop_listener(&self, interface: &str) {
        self.links.retire_listeners(interface, Some(&self.id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use yggdrasil_types::PrivateKey;

    #[test]
    fn stop_releases_the_port_even_while_the_accept_runtime_is_parked() {
        let runtime = || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
        };
        let first = runtime();
        let second = runtime();
        let (links, _rx) = Links::new(PrivateKey::generate());
        let links = Arc::new(links);
        let ephemeral = "tcp://127.0.0.1:0";
        let port = first.block_on(async {
            links.start().await.unwrap();
            links.listen_uri(ephemeral).await.unwrap()
        });
        assert!(links.stop_listener(ephemeral));
        // The first runtime cannot process the abort until it runs again.
        second.block_on(async {
            let uri = format!("tcp://127.0.0.1:{port}");
            let rebound =
                tokio::time::timeout(std::time::Duration::from_secs(2), links.listen_uri(&uri))
                    .await
                    .expect("rebind depended on scheduling a retired listener")
                    .unwrap();
            assert_eq!(port, rebound);
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                links.listen_uri(ephemeral),
            )
            .await
            .expect("unrelated bind waited for another socket")
            .unwrap();
        });
        // The reverse lifetime also matters. A retained registration must not
        // keep its socket open once the accept loop has been cancelled.
        drop(second);
        assert!(links.get_listeners().is_empty());
        std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
        links.stop();
    }

    #[tokio::test]
    async fn stop_makes_stream_ports_available_before_the_next_yield() {
        let (links, _rx) = Links::new(PrivateKey::generate());
        let links = Arc::new(links);
        links.start().await.unwrap();
        let port = links.listen_uri("tcp://127.0.0.1:0").await.unwrap();
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let uri = format!("tls://{addr}");
        assert!(links.stop_listener(&addr.to_string()));
        assert_eq!(links.listen_uri(&uri).await.unwrap(), port);
        links.stop();
        std::net::TcpListener::bind(addr).expect("manager stop must release the port");
    }

    #[tokio::test]
    async fn a_late_bind_cannot_join_a_restarted_manager() {
        let (links, _rx) = Links::new(PrivateKey::generate());
        links.start().await.unwrap();
        let links = Arc::new(links);
        let old = links.task_admission().unwrap();
        links.stop();
        links.start().await.unwrap();
        assert!(
            links
                .register_listener(
                    old,
                    Binding::default(),
                    ListenerName::direct("old"),
                    &[],
                    |_| async {}
                )
                .is_err()
        );
        assert!(!links.stop_listener("old"));
        links.stop();
    }
}
