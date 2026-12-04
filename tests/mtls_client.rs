//! End-to-end signer HTTPS/mTLS proxy client test.
//!
//! Starts a local TLS 1.3 server that requires a client certificate and offers
//! only X25519MLKEM768, then verifies that `reqwest` with the signer's
//! preconfigured aws-lc-rs TLS client can connect using the CA/identity PEMs.

use pqc_dkg_signer::build_proxy_http_client;
use pqc_dkg_signer::http_client::{PROXY_CA_ENV, PROXY_IDENTITY_ENV};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

fn ca() -> (CertifiedIssuer<'static, KeyPair>, CertificateDer<'static>) {
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let key = KeyPair::generate().expect("CA key");
    let issuer = CertifiedIssuer::self_signed(params, key).expect("CA cert");
    let cert = issuer.as_ref().der().clone();
    (issuer, cert)
}

fn issued(
    ca: &CertifiedIssuer<'static, KeyPair>,
    usage: ExtendedKeyUsagePurpose,
    server: bool,
) -> (rcgen::Certificate, KeyPair) {
    let mut params = CertificateParams::new(if server {
        vec!["localhost".to_string()]
    } else {
        Vec::<String>::new()
    })
    .expect("leaf params");
    if server {
        params
            .subject_alt_names
            .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }
    params.extended_key_usages = vec![usage];
    let key = KeyPair::generate().expect("leaf key");
    let cert = params.signed_by(&key, &*ca).expect("leaf cert");
    (cert, key)
}

fn server_config(
    ca_cert: CertificateDer<'static>,
    server_cert: rcgen::Certificate,
    server_key: KeyPair,
) -> Arc<ServerConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(ca_cert).expect("client CA");
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .expect("client verifier");
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![server_cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
        )
        .expect("server cert");
    Arc::new(config)
}

#[tokio::test]
async fn signer_https_client_connects_to_mtls_hybrid_proxy() {
    let (ca_issuer, ca_cert) = ca();
    let (server_cert, server_key) = issued(&ca_issuer, ExtendedKeyUsagePurpose::ServerAuth, true);
    let (client_cert, client_key) = issued(&ca_issuer, ExtendedKeyUsagePurpose::ClientAuth, false);
    let acceptor = TlsAcceptor::from(server_config(
        ca_cert.clone(),
        server_cert.clone(),
        server_key,
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let port = listener.local_addr().expect("addr").port();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut tls = acceptor.accept(tcp).await.expect("server handshake");
        let mut request = [0u8; 1024];
        let _ = tls.read(&mut request).await;
        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .expect("write response");
    });

    let dir = tempfile::tempdir().expect("temp dir");
    let ca_path = dir.path().join("ca.pem");
    let identity_path = dir.path().join("identity.pem");
    std::fs::write(&ca_path, ca_issuer.as_ref().pem()).expect("CA PEM");
    std::fs::write(
        &identity_path,
        format!("{}{}", client_cert.pem(), client_key.serialize_pem()),
    )
    .expect("identity PEM");
    std::env::set_var(PROXY_CA_ENV, &ca_path);
    std::env::set_var(PROXY_IDENTITY_ENV, &identity_path);
    let client = build_proxy_http_client(Duration::from_secs(5)).expect("client");
    let response = client
        .get(format!("https://localhost:{port}/health"))
        .send()
        .await;
    std::env::remove_var(PROXY_CA_ENV);
    std::env::remove_var(PROXY_IDENTITY_ENV);
    let response = response.expect("mTLS request");
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.expect("body"), "ok");
    server.await.expect("server task");
}
