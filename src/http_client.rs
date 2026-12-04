//! Proxy HTTP client construction with optional private-CA and mTLS identity.
//!
//! The signer uses loopback HTTP by default. For an mTLS-enabled proxy, set:
//! - `DKG_PQC_PROXY_CA`: PEM CA bundle that signed the proxy server certificate.
//! - `DKG_PQC_PROXY_IDENTITY`: combined PEM client certificate + private key.
//!
//! Files are read fail-closed; a missing or malformed file aborts the request.
//! The client explicitly uses the aws-lc-rs rustls provider so
//! `X25519MLKEM768` is available for a strict hybrid proxy listener.

use crate::error::{Result, SignerError};
use reqwest::Client;
use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519, X25519MLKEM768};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore};
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub const PROXY_CA_ENV: &str = "DKG_PQC_PROXY_CA";
pub const PROXY_IDENTITY_ENV: &str = "DKG_PQC_PROXY_IDENTITY";

/// Installs the aws-lc-rs provider once per process. Reqwest's no-provider
/// rustls feature requires this before any client is built.
pub fn install_default_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

pub fn build_proxy_http_client(timeout: Duration) -> Result<Client> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = env_path(PROXY_CA_ENV)? {
        let certificates = load_certificates(&path).map_err(|error| {
            SignerError::Dkg(format!("{PROXY_CA_ENV} {}: {error}", path.display()))
        })?;
        for certificate in certificates {
            roots.add(certificate).map_err(|error| {
                SignerError::Dkg(format!("{PROXY_CA_ENV} {}: {error}", path.display()))
            })?;
        }
    }

    let identity = match env_path(PROXY_IDENTITY_ENV)? {
        Some(path) => Some(load_identity(&path).map_err(|error| {
            SignerError::Dkg(format!("{PROXY_IDENTITY_ENV} {}: {error}", path.display()))
        })?),
        None => None,
    };

    build_client(timeout, roots, identity)
}

/// Public HTTPS client for external services such as a TSA. It uses the
/// bundled webpki roots and deliberately does not attach the proxy client
/// identity, so TSA traffic cannot leak the proxy certificate.
pub fn build_public_https_client(timeout: Duration) -> Result<Client> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    build_client(timeout, roots, None)
}

fn build_client(
    timeout: Duration,
    roots: RootCertStore,
    identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
) -> Result<Client> {
    install_default_provider();
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![X25519MLKEM768, X25519, SECP256R1, SECP384R1];
    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|error| SignerError::Dkg(format!("TLS versions: {error}")))?
        .with_root_certificates(roots);
    let mut tls = match identity {
        Some((certificates, key)) => builder
            .with_client_auth_cert(certificates, key)
            .map_err(|error| SignerError::Dkg(format!("client identity: {error}")))?,
        None => builder.with_no_client_auth(),
    };
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];

    Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .use_preconfigured_tls(tls)
        .build()
        .map_err(|error| SignerError::Dkg(format!("HTTP client: {error}")))
}

fn load_certificates(path: &Path) -> std::result::Result<Vec<CertificateDer<'static>>, String> {
    let mut reader = BufReader::new(File::open(path).map_err(|error| error.to_string())?);
    let certificates = rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|error| error.to_string())?;
    if certificates.is_empty() {
        return Err("contains no certificates".to_string());
    }
    Ok(certificates)
}

fn load_identity(
    path: &Path,
) -> std::result::Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    let certificates = load_certificates(path)?;
    let mut reader = BufReader::new(File::open(path).map_err(|error| error.to_string())?);
    let key = rustls_pemfile::private_key(&mut reader)
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "contains no private key".to_string())?;
    Ok((certificates, key))
}

fn env_path(name: &str) -> Result<Option<PathBuf>> {
    match std::env::var(name) {
        Ok(value) if !value.trim().is_empty() => Ok(Some(PathBuf::from(value.trim()))),
        Ok(_) => Ok(None),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(SignerError::Dkg(format!("{name}: {error}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_private_ca_and_combined_identity_pem() {
        let dir = tempfile::tempdir().expect("temp dir");
        let key = rcgen::KeyPair::generate().expect("key");
        let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("params");
        let certificate = params.self_signed(&key).expect("cert");
        let ca_path = dir.path().join("ca.pem");
        let identity_path = dir.path().join("identity.pem");
        std::fs::write(&ca_path, certificate.pem()).expect("write CA");
        std::fs::write(
            &identity_path,
            format!("{}{}", certificate.pem(), key.serialize_pem()),
        )
        .expect("write identity");

        std::env::set_var(PROXY_CA_ENV, &ca_path);
        std::env::set_var(PROXY_IDENTITY_ENV, &identity_path);
        let client = build_proxy_http_client(Duration::from_secs(1));
        std::env::remove_var(PROXY_CA_ENV);
        std::env::remove_var(PROXY_IDENTITY_ENV);
        client.expect("client with private CA and identity");
    }
}
