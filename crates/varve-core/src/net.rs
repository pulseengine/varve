//! The one place varve's HTTP clients get their TLS configuration.
//!
//! Every outbound HTTPS request varve makes (registry pulls, line indexes,
//! self-update) goes through an agent built from [`agent_builder`]. It pins the
//! rustls crypto provider to aws-lc-rs, whose default key-exchange order puts
//! the hybrid post-quantum group X25519MLKEM768 first (owner decision pqc-tls,
//! 2026-12-11).
//!
//! The provider is set on the agent, not left to a Cargo feature: ureq picks
//! the provider from the agent's TLS config first, then the process default,
//! and only then ring. wsc turns on ureq's default features, which compile
//! ring in, so without this setting varve would negotiate X25519 alone.

use std::sync::Arc;

use ureq::config::ConfigBuilder;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use ureq::typestate::AgentScope;

/// The crypto provider for every TLS connection varve opens.
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn tls_config(roots: RootCerts) -> TlsConfig {
    TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .root_certs(roots)
        .unversioned_rustls_crypto_provider(crypto_provider())
        .build()
}

/// An agent config builder with varve's TLS settings, trusting the
/// webpki roots. Callers add their own HTTP settings and build.
pub(crate) fn agent_builder() -> ConfigBuilder<AgentScope> {
    agent_builder_with_roots(RootCerts::WebPki)
}

fn agent_builder_with_roots(roots: RootCerts) -> ConfigBuilder<AgentScope> {
    ureq::Agent::config_builder().tls_config(tls_config(roots))
}

/// The key-exchange group a config offers first, read from the provider it
/// carries. `None` when the config names no provider, which leaves ureq to
/// fall back to ring.
#[cfg(test)]
pub(crate) fn first_kx_group(config: &ureq::config::Config) -> Option<String> {
    config
        .tls_config()
        .unversioned_rustls_crypto_provider()
        .as_ref()
        .and_then(|p| p.kx_groups.first().map(|g| format!("{:?}", g.name())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;

    /// Handshake with an in-process TLS server that accepts every group
    /// aws-lc-rs supports, classical ones included, and report the group the
    /// server negotiated. A client that offers only classical groups gets
    /// X25519 here, so the assertion fails on a classical fallback.
    fn negotiated_group_with_varve_agent() -> String {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("a throwaway certificate");
        let cert_der = certified.cert.der().clone();
        let key_der =
            rustls::pki_types::PrivateKeyDer::Pkcs8(certified.key_pair.serialize_der().into());
        let server_config = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("TLS 1.2 and 1.3")
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .expect("server certificate"),
        );

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let (tx, rx) = mpsc::channel();
        let server = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().expect("accept");
            let conn = rustls::ServerConnection::new(server_config).expect("server conn");
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                if tls.read(&mut byte).expect("read request") == 0 {
                    break;
                }
                request.push(byte[0]);
            }
            let group = tls
                .conn
                .negotiated_key_exchange_group()
                .map(|g| format!("{:?}", g.name()))
                .unwrap_or_else(|| "none".to_string());
            tx.send(group).expect("send group");
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .expect("write response");
            tls.conn.send_close_notify();
            let _ = tls.flush();
        });

        let root = ureq::tls::Certificate::from_pem(certified.cert.pem().as_bytes())
            .expect("root certificate");
        let agent = agent_builder_with_roots(RootCerts::Specific(Arc::new(vec![root])))
            .build()
            .new_agent();
        let body = agent
            .get(&format!("https://localhost:{port}/"))
            .call()
            .expect("HTTPS request to the in-process server")
            .body_mut()
            .read_to_string()
            .expect("body");
        assert_eq!(body, "ok");
        server.join().expect("server thread");
        rx.recv().expect("negotiated group")
    }

    // rivet: verifies REQ-PQCTLS-001
    #[test]
    fn the_shared_agent_offers_the_hybrid_group_first() {
        assert_eq!(
            first_kx_group(&agent_builder().build()).as_deref(),
            Some("X25519MLKEM768"),
            "the agent every varve HTTPS client is built from must carry aws-lc-rs"
        );
    }

    // rivet: verifies REQ-PQCTLS-001
    #[test]
    fn varve_negotiates_the_hybrid_post_quantum_group() {
        assert_eq!(
            negotiated_group_with_varve_agent(),
            "X25519MLKEM768",
            "varve's HTTPS client fell back to a classical key exchange"
        );
    }
}
