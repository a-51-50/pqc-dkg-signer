//! Proxy HTTP client construction with optional private-CA and mTLS identity.
//!
//! The signer uses loopback HTTP by default. For an mTLS-enabled proxy, set:
//! - `DKG_PQC_PROXY_CA`: PEM CA bundle that signed the proxy server certificate.
//! - `DKG_PQC_PROXY_IDENTITY`: combined PEM client certificate + private key.
//!
//! Files are read fail-closed; a missing or malformed file aborts the request.

use crate::error::{Result, SignerError};
use reqwest::{Certificate, Client, Identity};
use std::path::PathBuf;
use std::time::Duration;

pub const PROXY_CA_ENV: &str = "DKG_PQC_PROXY_CA";
pub const PROXY_IDENTITY_ENV: &str = "DKG_PQC_PROXY_IDENTITY";

pub fn build_proxy_http_client(timeout: Duration) -> Result<Client> {
    let mut builder = Client::builder().timeout(timeout);
    if let Some(path) = env_path(PROXY_CA_ENV)? {
        let pem = std::fs::read(&path).map_err(|error| {
            SignerError::Dkg(format!("read {PROXY_CA_ENV} {}: {error}", path.display()))
        })?;
        let certificates = Certificate::from_pem_bundle(&pem).map_err(|error| {
            SignerError::Dkg(format!("parse {PROXY_CA_ENV} {}: {error}", path.display()))
        })?;
        if certificates.is_empty() {
            return Err(SignerError::Dkg(format!(
                "{PROXY_CA_ENV} {} contains no certificates",
                path.display()
            )));
        }
        for certificate in certificates {
            builder = builder.add_root_certificate(certificate);
        }
    }
    if let Some(path) = env_path(PROXY_IDENTITY_ENV)? {
        let pem = std::fs::read(&path).map_err(|error| {
            SignerError::Dkg(format!(
                "read {PROXY_IDENTITY_ENV} {}: {error}",
                path.display()
            ))
        })?;
        let identity = Identity::from_pem(&pem).map_err(|error| {
            SignerError::Dkg(format!(
                "parse {PROXY_IDENTITY_ENV} {}: {error}",
                path.display()
            ))
        })?;
        builder = builder.identity(identity);
    }
    builder
        .build()
        .map_err(|error| SignerError::Dkg(format!("HTTP client: {error}")))
}

fn env_path(name: &str) -> Result<Option<PathBuf>> {
    match std::env::var(name) {
        Ok(value) if !value.trim().is_empty() => Ok(Some(PathBuf::from(value.trim()))),
        Ok(_) => Ok(None),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(SignerError::Dkg(format!("{name}: {error}"))),
    }
}
