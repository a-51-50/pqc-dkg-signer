use thiserror::Error;

/// Errors returned by the signer. All public verification paths are
/// fail-closed: an error never means "probably valid".
#[derive(Debug, Error)]
pub enum SignerError {
    #[error("invalid DKG seal: {0}")]
    InvalidSeal(String),

    #[error("invalid PQC attestation: {0}")]
    InvalidAttestation(String),

    #[error("invalid PQC key binding: {0}")]
    InvalidBinding(String),

    #[error("invalid DKG proof: {0}")]
    InvalidDkgProof(String),

    #[error("on-chain verification error: {0}")]
    Onchain(String),

    #[error("unsupported profile: {0}")]
    UnsupportedProfile(String),

    #[error("cryptographic operation failed: {0}")]
    Crypto(String),

    #[error("key file error: {0}")]
    KeyFile(String),

    #[error("trust store error: {0}")]
    Trust(String),

    #[error("DKG companion publish error: {0}")]
    Dkg(String),

    #[error("timestamp error: {0}")]
    Timestamp(String),

    #[error("evidence pack error: {0}")]
    Pack(String),

    #[error("time error: {0}")]
    Time(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, SignerError>;
