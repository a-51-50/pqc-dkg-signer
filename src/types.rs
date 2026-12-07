use crate::error::{Result, SignerError};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Duration;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

pub const ATTESTATION_TYPE: &str = "DkgPqcSealAttestation";
pub const ATTESTATION_VERSION: u32 = 1;
pub const DEFAULT_DOMAIN: &str = "dkg-pqc-seal/v1";
pub const SIGNING_DOMAIN: &[u8] = b"DKG-PQC-SEAL-V1\0";
pub const SIGNING_CONTEXT: &[u8] = b"DKG-PQC-SEAL-V1";
pub const MAX_CONTEXT_GRAPH_ID_LEN: usize = 512;
pub const MAX_KA_NAME_LEN: usize = 256;
pub const MAX_DOMAIN_LEN: usize = 128;
pub const MAX_RESERVED_KA_ID_DIGITS: usize = 78;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    MlDsa65,
    SlhDsa128s,
}

impl Profile {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ml-dsa-65",
            Self::SlhDsa128s => "slh-dsa-128s",
        }
    }

    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "ml-dsa-65" => Ok(Self::MlDsa65),
            "slh-dsa-128s" => {
                #[cfg(feature = "slh-dsa-128s")]
                {
                    Ok(Self::SlhDsa128s)
                }
                #[cfg(not(feature = "slh-dsa-128s"))]
                {
                    Err(SignerError::UnsupportedProfile(
                        "slh-dsa-128s is not enabled in this build; rebuild with --features slh-dsa-128s"
                            .to_string(),
                    ))
                }
            }
            other => Err(SignerError::UnsupportedProfile(other.to_string())),
        }
    }

    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa65 => 1952,
            Self::SlhDsa128s => 32,
        }
    }

    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa65 => 3309,
            Self::SlhDsa128s => 7856,
        }
    }

    pub const fn private_key_len(self) -> usize {
        match self {
            Self::MlDsa65 => 4032,
            Self::SlhDsa128s => 64,
        }
    }
}

pub fn supported_profiles() -> Vec<Profile> {
    #[cfg(not(feature = "slh-dsa-128s"))]
    {
        vec![Profile::MlDsa65]
    }
    #[cfg(feature = "slh-dsa-128s")]
    {
        vec![Profile::MlDsa65, Profile::SlhDsa128s]
    }
}

/// The subset of the DKG V10 finalize response that a PQC seal commits to.
/// This is intentionally DKG-native: the signature is over the EIP-712 digest
/// and its DKG context, not over an arbitrary JSON-LD document.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DkgSeal {
    pub context_graph_id: String,
    #[serde(default)]
    pub ka_name: Option<String>,
    pub merkle_root: String,
    pub eip712_digest: String,
    pub author_address: String,
    pub reserved_ka_id: String,
    pub scheme_version: u32,
    pub chain_id: u64,
    pub kav10_address: String,
}

impl DkgSeal {
    pub fn normalize(&self) -> Result<Self> {
        let mut normalized = self.clone();
        normalized.context_graph_id = normalized.context_graph_id.trim().to_string();
        normalized.ka_name = normalized
            .ka_name
            .as_ref()
            .map(|name| name.trim().to_string())
            .filter(|name| !name.is_empty());
        normalized.merkle_root = normalize_hex32(&normalized.merkle_root, "merkleRoot")?;
        normalized.eip712_digest = normalize_hex32(&normalized.eip712_digest, "eip712Digest")?;
        normalized.author_address = normalize_address(&normalized.author_address, "authorAddress")?;
        normalized.kav10_address = normalize_address(&normalized.kav10_address, "kav10Address")?;
        normalized.reserved_ka_id = normalize_decimal(&normalized.reserved_ka_id, "reservedKaId")?;
        normalized.validate()?;
        Ok(normalized)
    }

    pub fn validate(&self) -> Result<()> {
        if self.context_graph_id.is_empty()
            || self.context_graph_id.len() > MAX_CONTEXT_GRAPH_ID_LEN
        {
            return Err(SignerError::InvalidSeal(format!(
                "contextGraphId must be 1..={MAX_CONTEXT_GRAPH_ID_LEN} characters"
            )));
        }
        if self
            .ka_name
            .as_ref()
            .is_some_and(|name| name.len() > MAX_KA_NAME_LEN)
        {
            return Err(SignerError::InvalidSeal(format!(
                "kaName must be at most {MAX_KA_NAME_LEN} characters"
            )));
        }
        validate_hex32(&self.merkle_root, "merkleRoot")?;
        validate_hex32(&self.eip712_digest, "eip712Digest")?;
        validate_address(&self.author_address, "authorAddress")?;
        validate_address(&self.kav10_address, "kav10Address")?;
        validate_decimal(&self.reserved_ka_id, "reservedKaId")?;
        if self.scheme_version == 0 {
            return Err(SignerError::InvalidSeal(
                "schemeVersion must be greater than zero".to_string(),
            ));
        }
        if self.chain_id == 0 {
            return Err(SignerError::InvalidSeal(
                "chainId must be greater than zero".to_string(),
            ));
        }
        Ok(())
    }

    pub fn merkle_root_bytes(&self) -> Result<[u8; 32]> {
        hex32_bytes(&self.merkle_root, "merkleRoot")
    }

    pub fn eip712_digest_bytes(&self) -> Result<[u8; 32]> {
        hex32_bytes(&self.eip712_digest, "eip712Digest")
    }
}

#[derive(Debug, Clone, Default)]
pub struct SignOptions {
    /// RFC 3339 timestamp. If omitted, the current UTC time is used.
    pub created: Option<String>,
    /// RFC 3339 timestamp. Optional, but recommended for evidence bundles.
    pub expires: Option<String>,
    /// Hex-encoded nonce. If omitted, 16 random bytes are generated.
    pub nonce: Option<String>,
    /// Domain separation label. Defaults to `dkg-pqc-seal/v1`.
    pub domain: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PqcSealAttestation {
    #[serde(rename = "type")]
    pub attestation_type: String,
    pub version: u32,
    pub domain: String,
    pub profile: String,
    pub key_id: String,
    pub author_address: String,
    pub chain_id: u64,
    pub kav10_address: String,
    pub context_graph_id: String,
    #[serde(default)]
    pub ka_name: Option<String>,
    pub reserved_ka_id: String,
    pub scheme_version: u32,
    pub merkle_root: String,
    pub eip712_digest: String,
    pub created: String,
    #[serde(default)]
    pub expires: Option<String>,
    #[serde(default)]
    pub nonce: Option<String>,
    pub public_key: String,
    pub signature: String,
}

impl PqcSealAttestation {
    pub fn profile(&self) -> Result<Profile> {
        Profile::parse(&self.profile)
    }

    /// Deterministic, length-prefixed binary encoding of every signed field.
    /// The signature field is excluded; the public key is included so a key
    /// substitution is a signature failure, not a silent trust-store lookup.
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>> {
        let public_key = decode_b64(&self.public_key, "publicKey")?;
        let merkle_root = hex32_bytes(&self.merkle_root, "merkleRoot")?;
        let eip712_digest = hex32_bytes(&self.eip712_digest, "eip712Digest")?;

        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(SIGNING_DOMAIN);
        put_str(&mut out, &self.attestation_type);
        put_u32(&mut out, self.version);
        put_str(&mut out, &self.domain);
        put_str(&mut out, &self.profile);
        put_str(&mut out, &self.key_id);
        put_str(&mut out, &self.author_address);
        put_u64(&mut out, self.chain_id);
        put_str(&mut out, &self.kav10_address);
        put_str(&mut out, &self.context_graph_id);
        put_str(&mut out, self.ka_name.as_deref().unwrap_or(""));
        put_str(&mut out, &self.reserved_ka_id);
        put_u32(&mut out, self.scheme_version);
        put_bytes(&mut out, &merkle_root);
        put_bytes(&mut out, &eip712_digest);
        put_str(&mut out, &self.created);
        put_str(&mut out, self.expires.as_deref().unwrap_or(""));
        put_str(&mut out, self.nonce.as_deref().unwrap_or(""));
        put_bytes(&mut out, &public_key);
        Ok(out)
    }

    pub fn validate_common(&self) -> Result<()> {
        if self.attestation_type != ATTESTATION_TYPE {
            return Err(SignerError::InvalidAttestation(format!(
                "type must be {ATTESTATION_TYPE}"
            )));
        }
        if self.version != ATTESTATION_VERSION {
            return Err(SignerError::InvalidAttestation(format!(
                "unsupported attestation version {}",
                self.version
            )));
        }
        if self.domain.is_empty() || self.domain.len() > MAX_DOMAIN_LEN {
            return Err(SignerError::InvalidAttestation(format!(
                "domain must be 1..={MAX_DOMAIN_LEN} characters"
            )));
        }
        let profile = self.profile()?;
        if self.key_id.len() != 71 || !self.key_id.starts_with("sha256:") {
            return Err(SignerError::InvalidAttestation(
                "keyId must be sha256:<64 hex>".to_string(),
            ));
        }
        validate_address(&self.author_address, "authorAddress")?;
        if self.chain_id == 0 {
            return Err(SignerError::InvalidAttestation(
                "chainId must be greater than zero".to_string(),
            ));
        }
        validate_address(&self.kav10_address, "kav10Address")?;
        if self.context_graph_id.is_empty()
            || self.context_graph_id.len() > MAX_CONTEXT_GRAPH_ID_LEN
        {
            return Err(SignerError::InvalidAttestation(format!(
                "contextGraphId must be 1..={MAX_CONTEXT_GRAPH_ID_LEN} characters"
            )));
        }
        if self
            .ka_name
            .as_ref()
            .is_some_and(|name| name.len() > MAX_KA_NAME_LEN)
        {
            return Err(SignerError::InvalidAttestation(format!(
                "kaName must be at most {MAX_KA_NAME_LEN} characters"
            )));
        }
        validate_decimal(&self.reserved_ka_id, "reservedKaId")?;
        if self.scheme_version == 0 {
            return Err(SignerError::InvalidAttestation(
                "schemeVersion must be greater than zero".to_string(),
            ));
        }
        validate_hex32(&self.merkle_root, "merkleRoot")?;
        validate_hex32(&self.eip712_digest, "eip712Digest")?;
        parse_rfc3339(&self.created, "created")?;
        if let Some(expires) = &self.expires {
            parse_rfc3339(expires, "expires")?;
        }
        if let Some(nonce) = &self.nonce {
            if nonce.is_empty()
                || nonce.len() > 128
                || !nonce.chars().all(|c| c.is_ascii_hexdigit())
            {
                return Err(SignerError::InvalidAttestation(
                    "nonce must be 1..=128 hex characters".to_string(),
                ));
            }
        }
        let public_key = decode_b64(&self.public_key, "publicKey")?;
        if public_key.len() != profile.public_key_len() {
            return Err(SignerError::InvalidAttestation(format!(
                "publicKey length {} does not match profile {}",
                public_key.len(),
                self.profile
            )));
        }
        Ok(())
    }

    pub fn validate_shape(&self) -> Result<()> {
        self.validate_common()?;
        let profile = self.profile()?;
        let signature = decode_b64(&self.signature, "signature")?;
        if signature.len() != profile.signature_len() {
            return Err(SignerError::InvalidAttestation(format!(
                "signature length {} does not match profile {}",
                signature.len(),
                self.profile
            )));
        }
        Ok(())
    }

    pub fn to_json_pretty(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

#[derive(Debug, Clone)]
pub struct VerificationPolicy {
    /// Expected DKG author. If set, the attestation must carry exactly this
    /// author (case-insensitive 0x address comparison).
    pub expected_author: Option<String>,
    /// Profiles accepted by the verifier. Empty means no profile is accepted.
    pub allowed_profiles: Vec<Profile>,
    /// Require a matching, active key in the trust store.
    pub require_key_binding: bool,
    /// Reject expired attestations.
    pub check_expiry: bool,
    /// Tolerated clock skew for created/expires checks.
    pub clock_skew: Duration,
    pub expected_chain_id: Option<u64>,
    pub expected_kav10_address: Option<String>,
    pub expected_context_graph_id: Option<String>,
}

impl Default for VerificationPolicy {
    fn default() -> Self {
        Self {
            expected_author: None,
            allowed_profiles: supported_profiles(),
            require_key_binding: true,
            check_expiry: true,
            clock_skew: Duration::from_secs(300),
            expected_chain_id: None,
            expected_kav10_address: None,
            expected_context_graph_id: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationReport {
    pub is_valid: bool,
    pub integrity_valid: bool,
    pub authorship_bound: bool,
    pub trusted: bool,
    pub profile: String,
    pub key_id: String,
    pub errors: Vec<String>,
}

impl VerificationReport {
    pub fn new() -> Self {
        Self {
            is_valid: false,
            integrity_valid: false,
            authorship_bound: false,
            trusted: false,
            profile: String::new(),
            key_id: String::new(),
            errors: Vec::new(),
        }
    }

    pub fn error(&mut self, message: impl Into<String>) {
        self.errors.push(message.into());
    }

    pub fn finish(mut self) -> Self {
        self.is_valid =
            self.integrity_valid && self.authorship_bound && self.trusted && self.errors.is_empty();
        self
    }
}

impl Default for VerificationReport {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustStore {
    pub version: u32,
    pub keys: Vec<TrustedKey>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedKey {
    pub author_address: String,
    pub key_id: String,
    pub profile: String,
    pub public_key: String,
    #[serde(default)]
    pub valid_from: Option<String>,
    #[serde(default)]
    pub valid_until: Option<String>,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default)]
    pub label: Option<String>,
    /// SHA-256 of the signed `DkgPqcKeyBinding` JSON this entry came from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_sha256: Option<String>,
    /// EIP-712 digest covered by the author wallet's binding signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_eip712_digest: Option<String>,
    /// Chain ID covered by the wallet-signed binding, when imported from one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_id: Option<u64>,
    /// When a signed revocation took effect. Absent on a local-only revoke.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
    /// SHA-256 of the signed `DkgPqcKeyRevocation` JSON.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_sha256: Option<String>,
}

impl Default for TrustStore {
    fn default() -> Self {
        Self {
            version: 1,
            keys: Vec::new(),
        }
    }
}

impl TrustStore {
    pub fn from_json_str(value: &str) -> Result<Self> {
        let store: Self = serde_json::from_str(value)?;
        if store.version != 1 {
            return Err(SignerError::Trust(format!(
                "unsupported trust store version {}",
                store.version
            )));
        }
        for key in &store.keys {
            key.validate()?;
        }
        Ok(store)
    }

    pub fn to_json_pretty(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn canonical_hash(&self) -> Result<String> {
        let bytes = serde_json::to_vec(self)?;
        Ok(format!("sha256:{}", hex::encode(Sha256::digest(bytes))))
    }

    pub fn upsert(&mut self, key: TrustedKey) -> Result<()> {
        key.validate()?;
        if let Some(existing) = self.keys.iter_mut().find(|existing| {
            existing
                .author_address
                .eq_ignore_ascii_case(&key.author_address)
                && existing.key_id.eq_ignore_ascii_case(&key.key_id)
        }) {
            *existing = key;
        } else {
            self.keys.push(key);
        }
        Ok(())
    }

    pub fn revoke(&mut self, author_address: &str, key_id: &str) -> Result<()> {
        let key = self
            .keys
            .iter_mut()
            .find(|key| {
                key.author_address.eq_ignore_ascii_case(author_address)
                    && key.key_id.eq_ignore_ascii_case(key_id)
            })
            .ok_or_else(|| {
                SignerError::Trust(format!(
                    "no key binding for author {author_address} and key {key_id}"
                ))
            })?;
        key.revoked = true;
        if key.revoked_at.is_none() {
            key.revoked_at = Some(now_rfc3339()?);
        }
        Ok(())
    }

    pub fn find(&self, author_address: &str, key_id: &str) -> Option<&TrustedKey> {
        self.keys.iter().find(|key| {
            key.author_address.eq_ignore_ascii_case(author_address)
                && key.key_id.eq_ignore_ascii_case(key_id)
        })
    }
}

impl TrustedKey {
    pub fn validate(&self) -> Result<()> {
        validate_address(&self.author_address, "trustStore.authorAddress")?;
        if self.key_id.len() != 71 || !self.key_id.starts_with("sha256:") {
            return Err(SignerError::Trust(
                "trust store keyId must be sha256:<64 hex>".to_string(),
            ));
        }
        let profile = Profile::parse(&self.profile)?;
        let public_key = decode_b64(&self.public_key, "trustStore.publicKey")?;
        if public_key.len() != profile.public_key_len() {
            return Err(SignerError::Trust(format!(
                "trust store public key length {} does not match profile {}",
                public_key.len(),
                self.profile
            )));
        }
        if key_id_for(profile, &public_key) != self.key_id {
            return Err(SignerError::Trust(
                "trust store keyId does not match its publicKey".to_string(),
            ));
        }
        if let Some(valid_from) = &self.valid_from {
            parse_rfc3339(valid_from, "trustStore.validFrom")?;
        }
        if let Some(valid_until) = &self.valid_until {
            parse_rfc3339(valid_until, "trustStore.validUntil")?;
        }
        if let Some(binding_sha256) = &self.binding_sha256 {
            validate_sha256(binding_sha256, "trustStore.bindingSha256")?;
        }
        if let Some(digest) = &self.binding_eip712_digest {
            validate_hex32(digest, "trustStore.bindingEip712Digest")?;
        }
        if let Some(revoked_at) = &self.revoked_at {
            parse_rfc3339(revoked_at, "trustStore.revokedAt")?;
        }
        if let Some(revocation_sha256) = &self.revocation_sha256 {
            validate_sha256(revocation_sha256, "trustStore.revocationSha256")?;
        }
        Ok(())
    }

    pub fn public_key_sha256(&self) -> Result<String> {
        let public_key = decode_b64(&self.public_key, "trustStore.publicKey")?;
        Ok(format!(
            "sha256:{}",
            hex::encode(Sha256::digest(public_key))
        ))
    }

    /// Current-state policy: the key is inside its validity window and no
    /// revocation is in effect yet. A revocation dated in the future does not
    /// invalidate the key before that instant.
    pub fn is_active(&self, now: OffsetDateTime, skew: Duration) -> bool {
        if self.revoked {
            let Ok(revoked_at) = self.revoked_at_parsed() else {
                return false;
            };
            if now + time::Duration::seconds(skew.as_secs() as i64) < revoked_at {
                return self.within_window(now, skew);
            }
            return false;
        }
        self.within_window(now, skew)
    }

    /// Historical policy: was this key valid at `instant`? A later revocation
    /// does not erase signatures the key made while it was valid.
    pub fn covers_at(&self, instant: OffsetDateTime, skew: Duration) -> bool {
        if self.revoked {
            match self
                .revoked_at
                .as_deref()
                .map(|value| OffsetDateTime::parse(value, &Rfc3339))
            {
                Some(Ok(revoked_at))
                    if instant + time::Duration::seconds(skew.as_secs() as i64) < revoked_at => {}
                _ => return false,
            }
        }
        self.within_window(instant, skew)
    }

    fn within_window(&self, instant: OffsetDateTime, skew: Duration) -> bool {
        let skew_secs = skew.as_secs() as i64;
        if let Some(valid_from) = &self.valid_from {
            let Ok(valid_from) = OffsetDateTime::parse(valid_from, &Rfc3339) else {
                return false;
            };
            if instant + time::Duration::seconds(skew_secs) < valid_from {
                return false;
            }
        }
        if let Some(valid_until) = &self.valid_until {
            let Ok(valid_until) = OffsetDateTime::parse(valid_until, &Rfc3339) else {
                return false;
            };
            if instant - time::Duration::seconds(skew_secs) > valid_until {
                return false;
            }
        }
        true
    }

    fn revoked_at_parsed(&self) -> Result<OffsetDateTime> {
        match &self.revoked_at {
            Some(value) => OffsetDateTime::parse(value, &Rfc3339)
                .map_err(|error| SignerError::Time(format!("trustStore.revokedAt: {error}"))),
            None => Err(SignerError::Trust(
                "trusted key is revoked without a revocation timestamp".to_string(),
            )),
        }
    }
}

pub fn now_rfc3339() -> Result<String> {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .map_err(|error| SignerError::Time(error.to_string()))
}

pub fn parse_rfc3339(value: &str, field: &str) -> Result<OffsetDateTime> {
    OffsetDateTime::parse(value, &Rfc3339)
        .map_err(|error| SignerError::Time(format!("{field}: {error}")))
}

pub fn normalize_address(value: &str, field: &str) -> Result<String> {
    let value = value.trim();
    let raw = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    if raw.len() != 40 || !raw.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(SignerError::InvalidSeal(format!(
            "{field} must be a 20-byte 0x-prefixed hex address"
        )));
    }
    Ok(format!("0x{}", raw.to_ascii_lowercase()))
}

pub fn validate_address(value: &str, field: &str) -> Result<()> {
    let raw = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    if value.starts_with("0x") && raw.len() == 40 && raw.chars().all(|c| c.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(SignerError::InvalidSeal(format!(
            "{field} must be a 20-byte 0x-prefixed hex address"
        )))
    }
}

pub fn normalize_hex32(value: &str, field: &str) -> Result<String> {
    let raw = value
        .trim()
        .strip_prefix("0x")
        .or_else(|| value.trim().strip_prefix("0X"))
        .unwrap_or(value.trim());
    if raw.len() != 64 || !raw.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(SignerError::InvalidSeal(format!(
            "{field} must be a 32-byte 0x-prefixed hex value"
        )));
    }
    Ok(format!("0x{}", raw.to_ascii_lowercase()))
}

pub fn validate_sha256(value: &str, field: &str) -> Result<()> {
    let raw = value
        .strip_prefix("sha256:")
        .ok_or_else(|| SignerError::InvalidSeal(format!("{field} must be sha256:<64 hex>")))?;
    if raw.len() != 64 || !raw.chars().all(|character| character.is_ascii_hexdigit()) {
        return Err(SignerError::InvalidSeal(format!(
            "{field} must be sha256:<64 hex>"
        )));
    }
    Ok(())
}

pub fn validate_hex32(value: &str, field: &str) -> Result<()> {
    let raw = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    if raw.len() == 64 && raw.chars().all(|c| c.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(SignerError::InvalidSeal(format!(
            "{field} must be a 32-byte 0x-prefixed hex value"
        )))
    }
}

pub fn hex32_bytes(value: &str, field: &str) -> Result<[u8; 32]> {
    let raw = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    if raw.len() != 64 {
        return Err(SignerError::InvalidSeal(format!(
            "{field} must be 32 bytes"
        )));
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(raw, &mut out)
        .map_err(|error| SignerError::InvalidSeal(format!("{field}: {error}")))?;
    Ok(out)
}

pub fn normalize_decimal(value: &str, field: &str) -> Result<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || !trimmed.chars().all(|c| c.is_ascii_digit()) {
        return Err(SignerError::InvalidSeal(format!(
            "{field} must be a decimal uint256 string"
        )));
    }
    let without_zeros = trimmed.trim_start_matches('0');
    let normalized = if without_zeros.is_empty() {
        "0"
    } else {
        without_zeros
    };
    if normalized.len() > MAX_RESERVED_KA_ID_DIGITS {
        return Err(SignerError::InvalidSeal(format!(
            "{field} exceeds a uint256"
        )));
    }
    Ok(normalized.to_string())
}

pub fn validate_decimal(value: &str, field: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > MAX_RESERVED_KA_ID_DIGITS
        || !value.chars().all(|c| c.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return Err(SignerError::InvalidSeal(format!(
            "{field} must be a normalized decimal uint256 string"
        )));
    }
    Ok(())
}

pub fn key_id_for(profile: Profile, public_key: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(profile.as_str().as_bytes());
    hasher.update([0u8]);
    hasher.update(public_key);
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

pub fn encode_b64(value: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(value)
}

pub fn decode_b64(value: &str, field: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|error| SignerError::InvalidAttestation(format!("{field}: {error}")))
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_str(out: &mut Vec<u8>, value: &str) {
    put_bytes(out, value.as_bytes());
}

fn put_bytes(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value);
}
