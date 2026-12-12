//! Exercise the standalone TLS API before starting a Links manager.
//! Run in its own process so another test cannot install a provider first.
use yggdrasil_link::create_insecure_client_config;

#[test]
fn standalone_tls_uses_the_configured_provider_without_global_setup() {
    let client = create_insecure_client_config();
    let expected = rustls::crypto::ring::default_provider();
    let suites = |provider: &rustls::crypto::CryptoProvider| {
        provider
            .cipher_suites
            .iter()
            .map(|s| s.suite())
            .collect::<Vec<_>>()
    };
    assert_eq!(suites(client.crypto_provider()), suites(&expected));
}
