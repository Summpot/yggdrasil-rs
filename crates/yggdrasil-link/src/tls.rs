//! TLS link implementation using tokio-rustls.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream as ClientTlsStream;
use tokio_rustls::server::TlsStream as ServerTlsStream;
use yggdrasil_types::PublicKey;

use crate::framed::FramedStream;
use crate::link::{Link, LinkConfig, LinkError, LinkInfo};

/// A TLS-wrapped TCP link (client side).
pub struct TlsClientLink {
    info: LinkInfo,
    stream: FramedStream<ClientTlsStream<TcpStream>>,
}

impl TlsClientLink {
    /// Create a new TLS client link from an established connection.
    pub fn new(
        stream: ClientTlsStream<TcpStream>,
        remote_key: PublicKey,
        remote_addr: SocketAddr,
        local_addr: SocketAddr,
        config: LinkConfig,
    ) -> Self {
        Self {
            info: LinkInfo {
                remote_key,
                remote_addr,
                local_addr,
                link_type: "tls".to_string(),
                outbound: true,
                established: Instant::now(),
            },
            stream: FramedStream::new(stream, config.max_message_size),
        }
    }

    /// Connect to a remote address with TLS.
    pub async fn connect(
        addr: SocketAddr,
        remote_key: PublicKey,
        config: LinkConfig,
        tls_config: Arc<rustls::ClientConfig>,
        server_name: &str,
    ) -> Result<Self, LinkError> {
        let stream = tokio::time::timeout(config.timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| LinkError::Timeout)?
            .map_err(LinkError::Io)?;

        let local_addr = stream.local_addr()?;
        let remote_addr = stream.peer_addr()?;

        let connector = TlsConnector::from(tls_config);
        let server_name = ServerName::try_from(server_name.to_string())
            .map_err(|_| LinkError::Tls("invalid server name".to_string()))?;

        let tls_stream = connector
            .connect(server_name, stream)
            .await
            .map_err(|e| LinkError::Tls(e.to_string()))?;

        Ok(Self::new(
            tls_stream,
            remote_key,
            remote_addr,
            local_addr,
            config,
        ))
    }
}

#[async_trait]
impl Link for TlsClientLink {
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

/// A TLS-wrapped TCP link (server side).
pub struct TlsServerLink {
    info: LinkInfo,
    stream: FramedStream<ServerTlsStream<TcpStream>>,
}

impl TlsServerLink {
    /// Create a new TLS server link from an established connection.
    pub fn new(
        stream: ServerTlsStream<TcpStream>,
        remote_key: PublicKey,
        remote_addr: SocketAddr,
        local_addr: SocketAddr,
        config: LinkConfig,
    ) -> Self {
        Self {
            info: LinkInfo {
                remote_key,
                remote_addr,
                local_addr,
                link_type: "tls".to_string(),
                outbound: false,
                established: Instant::now(),
            },
            stream: FramedStream::new(stream, config.max_message_size),
        }
    }
}

#[async_trait]
impl Link for TlsServerLink {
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

// Shared transport policy. QUIC consumes the raw configs, while the TLS
// stream API also supports explicit key logging via SSLKEYLOGFILE.
pub(crate) fn peer_client_config() -> rustls::ClientConfig {
    rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(InsecureServerVerifier))
        .with_no_client_auth()
}

/// Create a TLS client configuration for the self-signed peering transport.
///
/// Certificate chains and TLS signatures are not verified here. The caller
/// must authenticate the peer separately. Supports SSLKEYLOGFILE.
pub fn create_insecure_client_config() -> Arc<rustls::ClientConfig> {
    let mut config = peer_client_config();
    config.key_log = Arc::new(rustls::KeyLogFile::new());

    Arc::new(config)
}

pub(crate) fn peer_server_config(
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> Result<rustls::ServerConfig, LinkError> {
    rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(|e| LinkError::Tls(e.to_string()))
}

/// Create a TLS server configuration with the given certificate and key.
/// Supports SSLKEYLOGFILE for stream TLS.
pub fn create_server_config(
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<rustls::ServerConfig>, LinkError> {
    let mut config = peer_server_config(cert, key)?;
    config.key_log = Arc::new(rustls::KeyLogFile::new());

    Ok(Arc::new(config))
}

/// Server certificate verifier that accepts any certificate.
#[derive(Debug)]
struct InsecureServerVerifier;

impl rustls::client::danger::ServerCertVerifier for InsecureServerVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ECDSA_NISTP521_SHA512,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::ED25519,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::PrivatePkcs8KeyDer;

    #[test]
    fn shared_configs_used_by_quic_do_not_request_key_logging() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let server = peer_server_config(cert.cert.der().clone(), key.into()).unwrap();
        let client = peer_client_config();
        for label in ["CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_TRAFFIC_SECRET_0"] {
            assert!(!client.key_log.will_log(label));
            assert!(!server.key_log.will_log(label));
        }
    }
}
