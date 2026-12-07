//! Wallet-signed key bindings for DKG authors.
//!
//! The local trust store is only a cache. The authoritative artifact is a
//! `DkgPqcKeyBinding` Knowledge Asset whose EIP-712 payload is signed by the
//! same Ethereum key that DKG uses as the Knowledge Asset author. This module
//! builds, verifies and converts that artifact; it never handles the wallet's
//! private key, so signing stays in the operator's wallet.

use crate::dkg::DkgQuad;
use crate::error::{Result, SignerError};
use crate::types::{
    decode_b64, encode_b64, key_id_for, normalize_address, parse_rfc3339, validate_address,
    validate_hex32, Profile, TrustStore, TrustedKey,
};
use k256::ecdsa::{RecoveryId, Signature as EcdsaSignature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sha3::Keccak256;
use std::time::Duration;
use time::OffsetDateTime;

pub const KEY_BINDING_TYPE: &str = "DkgPqcKeyBinding";
pub const KEY_BINDING_VERSION: u32 = 1;
pub const KEY_REVOCATION_TYPE: &str = "DkgPqcKeyRevocation";
pub const KEY_REVOCATION_VERSION: u32 = 1;

/// Application-level EIP-712 domain. It is deliberately separate from the DKG
/// Knowledge Asset attestation domain: a signature for a key binding must never
/// be replayable as a Knowledge Asset author attestation, or vice versa.
pub const EIP712_DOMAIN_NAME: &str = "DKG PQC Key Registry";
pub const EIP712_DOMAIN_VERSION: &str = "1";
pub const EIP712_VERIFYING_CONTRACT: &str = "0x0000000000000000000000000000000000000000";

const DOMAIN_TYPE: &str =
    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";
const BINDING_TYPE: &str = "PqcKeyBinding(address author,string keyId,string profile,bytes publicKey,string validFrom,string validUntil,string revocationUri,string created)";
const REVOCATION_TYPE: &str =
    "PqcKeyRevocation(address author,string keyId,string revokedAt,string reason)";

const DKG_NS: &str = "http://dkg.io/ontology/";
const MAX_URI_LEN: usize = 1024;
const MAX_REASON_LEN: usize = 1024;

/// A DKG author's wallet attestation that a PQC public key belongs to them.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PqcKeyBinding {
    #[serde(rename = "type")]
    pub binding_type: String,
    pub version: u32,
    pub author_address: String,
    pub key_id: String,
    pub profile: String,
    pub public_key: String,
    #[serde(default)]
    pub valid_from: Option<String>,
    #[serde(default)]
    pub valid_until: Option<String>,
    #[serde(default)]
    pub revocation_uri: Option<String>,
    pub chain_id: u64,
    pub created: String,
    pub eip712_digest: String,
    #[serde(default)]
    pub signature: String,
}

impl PqcKeyBinding {
    /// Builds an unsigned binding template and computes its EIP-712 digest.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        author_address: &str,
        profile: Profile,
        public_key: &[u8],
        chain_id: u64,
        valid_from: Option<String>,
        valid_until: Option<String>,
        revocation_uri: Option<String>,
        created: Option<String>,
    ) -> Result<Self> {
        let author_address = normalize_address(author_address, "authorAddress")?;
        if chain_id == 0 {
            return Err(SignerError::InvalidBinding(
                "chainId must be greater than zero".to_string(),
            ));
        }
        if public_key.len() != profile.public_key_len() {
            return Err(SignerError::InvalidBinding(format!(
                "public key length {} does not match profile {}",
                public_key.len(),
                profile.as_str()
            )));
        }
        let valid_from = normalize_optional(valid_from);
        let valid_until = normalize_optional(valid_until);
        let revocation_uri = normalize_optional(revocation_uri);
        let created = created.unwrap_or(crate::types::now_rfc3339()?);
        let mut binding = Self {
            binding_type: KEY_BINDING_TYPE.to_string(),
            version: KEY_BINDING_VERSION,
            key_id: key_id_for(profile, public_key),
            author_address,
            profile: profile.as_str().to_string(),
            public_key: encode_b64(public_key),
            valid_from,
            valid_until,
            revocation_uri,
            chain_id,
            created,
            eip712_digest: String::new(),
            signature: String::new(),
        };
        binding.refresh_eip712_digest()?;
        binding.validate_unsigned()?;
        Ok(binding)
    }

    /// Attaches a 65-byte `r || s || v` wallet signature after checking that it
    /// recovers to `authorAddress`.
    pub fn with_signature(mut self, signature: &str) -> Result<Self> {
        self.signature = normalize_signature(signature)?;
        self.validate_signed()?;
        Ok(self)
    }

    pub fn profile(&self) -> Result<Profile> {
        Profile::parse(&self.profile)
    }

    pub fn public_key_bytes(&self) -> Result<Vec<u8>> {
        decode_b64(&self.public_key, "binding.publicKey")
    }

    pub fn refresh_eip712_digest(&mut self) -> Result<()> {
        self.eip712_digest = format!("0x{}", hex::encode(self.eip712_digest_bytes()?));
        Ok(())
    }

    pub fn eip712_digest_bytes(&self) -> Result<[u8; 32]> {
        let profile = self.profile()?;
        let public_key = decode_b64(&self.public_key, "binding.publicKey")?;
        if public_key.len() != profile.public_key_len() {
            return Err(SignerError::InvalidBinding(format!(
                "public key length {} does not match profile {}",
                public_key.len(),
                self.profile
            )));
        }
        let domain = domain_separator(self.chain_id);
        let struct_hash = keccak_concat(&[
            &keccak(BINDING_TYPE.as_bytes()),
            &address_word(&self.author_address)?,
            &keccak(self.key_id.as_bytes()),
            &keccak(self.profile.as_bytes()),
            &keccak(&public_key),
            &keccak(self.valid_from.as_deref().unwrap_or("").as_bytes()),
            &keccak(self.valid_until.as_deref().unwrap_or("").as_bytes()),
            &keccak(self.revocation_uri.as_deref().unwrap_or("").as_bytes()),
            &keccak(self.created.as_bytes()),
        ]);
        Ok(eip712_digest(domain, struct_hash))
    }

    pub fn typed_data(&self) -> Result<Value> {
        let public_key = self.public_key_bytes()?;
        Ok(json!({
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"},
                    {"name": "version", "type": "string"},
                    {"name": "chainId", "type": "uint256"},
                    {"name": "verifyingContract", "type": "address"}
                ],
                "PqcKeyBinding": [
                    {"name": "author", "type": "address"},
                    {"name": "keyId", "type": "string"},
                    {"name": "profile", "type": "string"},
                    {"name": "publicKey", "type": "bytes"},
                    {"name": "validFrom", "type": "string"},
                    {"name": "validUntil", "type": "string"},
                    {"name": "revocationUri", "type": "string"},
                    {"name": "created", "type": "string"}
                ]
            },
            "primaryType": "PqcKeyBinding",
            "domain": {
                "name": EIP712_DOMAIN_NAME,
                "version": EIP712_DOMAIN_VERSION,
                "chainId": self.chain_id,
                "verifyingContract": EIP712_VERIFYING_CONTRACT
            },
            "message": {
                "author": self.author_address,
                "keyId": self.key_id,
                "profile": self.profile,
                "publicKey": format!("0x{}", hex::encode(public_key)),
                "validFrom": self.valid_from.as_deref().unwrap_or(""),
                "validUntil": self.valid_until.as_deref().unwrap_or(""),
                "revocationUri": self.revocation_uri.as_deref().unwrap_or(""),
                "created": self.created
            }
        }))
    }

    pub fn validate_unsigned(&self) -> Result<()> {
        if self.binding_type != KEY_BINDING_TYPE {
            return Err(SignerError::InvalidBinding(format!(
                "type must be {KEY_BINDING_TYPE}"
            )));
        }
        if self.version != KEY_BINDING_VERSION {
            return Err(SignerError::InvalidBinding(format!(
                "unsupported key binding version {}",
                self.version
            )));
        }
        validate_address(&self.author_address, "binding.authorAddress")?;
        if self.key_id.len() != 71 || !self.key_id.starts_with("sha256:") {
            return Err(SignerError::InvalidBinding(
                "keyId must be sha256:<64 hex>".to_string(),
            ));
        }
        let profile = self.profile()?;
        let public_key = self.public_key_bytes()?;
        if public_key.len() != profile.public_key_len() {
            return Err(SignerError::InvalidBinding(format!(
                "public key length {} does not match profile {}",
                public_key.len(),
                self.profile
            )));
        }
        if key_id_for(profile, &public_key) != self.key_id {
            return Err(SignerError::InvalidBinding(
                "keyId does not match the public key".to_string(),
            ));
        }
        if self.chain_id == 0 {
            return Err(SignerError::InvalidBinding(
                "chainId must be greater than zero".to_string(),
            ));
        }
        parse_rfc3339(&self.created, "binding.created")?;
        let valid_from = self
            .valid_from
            .as_deref()
            .map(|value| parse_rfc3339(value, "binding.validFrom"))
            .transpose()?;
        let valid_until = self
            .valid_until
            .as_deref()
            .map(|value| parse_rfc3339(value, "binding.validUntil"))
            .transpose()?;
        if let (Some(from), Some(until)) = (valid_from, valid_until) {
            if until <= from {
                return Err(SignerError::InvalidBinding(
                    "validUntil must be later than validFrom".to_string(),
                ));
            }
        }
        if let Some(uri) = &self.revocation_uri {
            if uri.is_empty() || uri.len() > MAX_URI_LEN {
                return Err(SignerError::InvalidBinding(format!(
                    "revocationUri must be 1..={MAX_URI_LEN} characters"
                )));
            }
        }
        let expected = format!("0x{}", hex::encode(self.eip712_digest_bytes()?));
        if self.eip712_digest.is_empty() {
            return Err(SignerError::InvalidBinding(
                "eip712Digest is missing".to_string(),
            ));
        }
        validate_hex32(&self.eip712_digest, "binding.eip712Digest")?;
        if !self.eip712_digest.eq_ignore_ascii_case(&expected) {
            return Err(SignerError::InvalidBinding(
                "eip712Digest does not match the binding fields".to_string(),
            ));
        }
        Ok(())
    }

    pub fn validate_signed(&self) -> Result<()> {
        self.validate_unsigned()?;
        let digest = self.eip712_digest_bytes()?;
        verify_wallet_signature(&self.author_address, &digest, &self.signature)
    }

    pub fn is_active_at(&self, instant: OffsetDateTime, skew: Duration) -> bool {
        let skew_secs = skew.as_secs() as i64;
        if let Some(valid_from) = &self.valid_from {
            let Ok(valid_from) =
                OffsetDateTime::parse(valid_from, &time::format_description::well_known::Rfc3339)
            else {
                return false;
            };
            if instant + time::Duration::seconds(skew_secs) < valid_from {
                return false;
            }
        }
        if let Some(valid_until) = &self.valid_until {
            let Ok(valid_until) =
                OffsetDateTime::parse(valid_until, &time::format_description::well_known::Rfc3339)
            else {
                return false;
            };
            if instant - time::Duration::seconds(skew_secs) > valid_until {
                return false;
            }
        }
        true
    }

    pub fn binding_hash(&self) -> Result<String> {
        let bytes = serde_json::to_vec(self)?;
        Ok(format!("sha256:{}", hex::encode(Sha256::digest(bytes))))
    }

    pub fn to_json_pretty(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Converts a verified binding into a trust-store entry. The wallet
    /// signature is checked here; callers cannot import an unsigned binding.
    pub fn to_trusted_key(&self, label: Option<String>) -> Result<TrustedKey> {
        self.validate_signed()?;
        Ok(TrustedKey {
            author_address: self.author_address.clone(),
            key_id: self.key_id.clone(),
            profile: self.profile.clone(),
            public_key: self.public_key.clone(),
            valid_from: self.valid_from.clone(),
            valid_until: self.valid_until.clone(),
            revoked: false,
            label,
            binding_sha256: Some(self.binding_hash()?),
            binding_eip712_digest: Some(self.eip712_digest.clone()),
            chain_id: Some(self.chain_id),
            revoked_at: None,
            revocation_sha256: None,
        })
    }

    /// Companion Knowledge Asset quads. The full signed binding is embedded as
    /// one literal so a verifier reconstructs the exact signed bytes; the other
    /// quads are indexes for discovery.
    pub fn quads(&self) -> Result<Vec<DkgQuad>> {
        self.validate_signed()?;
        let subject = binding_subject(&self.key_id);
        let json = serde_json::to_string(self)?;
        let mut quads = vec![
            quad(&subject, "pqcKeyBinding", rdf_literal(&json)),
            quad(
                &subject,
                "pqcKeyBindingHash",
                rdf_literal(&self.binding_hash()?),
            ),
            quad(&subject, "pqcAuthor", rdf_literal(&self.author_address)),
            quad(&subject, "pqcKeyId", rdf_literal(&self.key_id)),
            quad(&subject, "pqcProfile", rdf_literal(&self.profile)),
            quad(
                &subject,
                "pqcEip712Digest",
                rdf_literal(&self.eip712_digest),
            ),
        ];
        if let Some(valid_from) = &self.valid_from {
            quads.push(quad(&subject, "pqcValidFrom", rdf_literal(valid_from)));
        }
        if let Some(valid_until) = &self.valid_until {
            quads.push(quad(&subject, "pqcValidUntil", rdf_literal(valid_until)));
        }
        if let Some(uri) = &self.revocation_uri {
            quads.push(quad(&subject, "pqcRevocationUri", rdf_literal(uri)));
        }
        Ok(quads)
    }

    pub fn subject(&self) -> String {
        binding_subject(&self.key_id)
    }

    /// Builds the two unsigned artifacts for a key rotation: a new binding for
    /// the same author/chain and a revocation of the old key. Both still need
    /// the author wallet's signature.
    #[allow(clippy::too_many_arguments)]
    pub fn rotation_plan(
        old: &PqcKeyBinding,
        new_profile: Profile,
        new_public_key: &[u8],
        valid_from: Option<String>,
        valid_until: Option<String>,
        revoked_at: String,
        reason: Option<String>,
    ) -> Result<(PqcKeyBinding, PqcKeyRevocation)> {
        old.validate_signed()?;
        if new_public_key.len() != new_profile.public_key_len() {
            return Err(SignerError::InvalidBinding(format!(
                "new public key length {} does not match profile {}",
                new_public_key.len(),
                new_profile.as_str()
            )));
        }
        let new_key_id = key_id_for(new_profile, new_public_key);
        if new_key_id.eq_ignore_ascii_case(&old.key_id) {
            return Err(SignerError::InvalidBinding(
                "rotation key must differ from the current key".to_string(),
            ));
        }
        let revoked_at_time = parse_rfc3339(&revoked_at, "revokedAt")?;
        let old_created = parse_rfc3339(&old.created, "old.created")?;
        if revoked_at_time < old_created {
            return Err(SignerError::InvalidBinding(
                "revokedAt must not be before the old binding was created".to_string(),
            ));
        }
        let new_binding = PqcKeyBinding::new(
            &old.author_address,
            new_profile,
            new_public_key,
            old.chain_id,
            valid_from,
            valid_until,
            Some(key_revocation_subject(&new_key_id)),
            None,
        )?;
        let revocation = PqcKeyRevocation::new(
            &old.author_address,
            &old.key_id,
            revoked_at,
            reason.or_else(|| Some("key rotation".to_string())),
            old.chain_id,
        )?;
        Ok((new_binding, revocation))
    }
}

/// A wallet-signed revocation of one PQC key. It is effective from `revokedAt`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PqcKeyRevocation {
    #[serde(rename = "type")]
    pub revocation_type: String,
    pub version: u32,
    pub author_address: String,
    pub key_id: String,
    pub revoked_at: String,
    #[serde(default)]
    pub reason: Option<String>,
    pub chain_id: u64,
    pub eip712_digest: String,
    #[serde(default)]
    pub signature: String,
}

impl PqcKeyRevocation {
    pub fn new(
        author_address: &str,
        key_id: &str,
        revoked_at: String,
        reason: Option<String>,
        chain_id: u64,
    ) -> Result<Self> {
        let author_address = normalize_address(author_address, "authorAddress")?;
        if key_id.len() != 71 || !key_id.starts_with("sha256:") {
            return Err(SignerError::InvalidBinding(
                "keyId must be sha256:<64 hex>".to_string(),
            ));
        }
        if chain_id == 0 {
            return Err(SignerError::InvalidBinding(
                "chainId must be greater than zero".to_string(),
            ));
        }
        let mut revocation = Self {
            revocation_type: KEY_REVOCATION_TYPE.to_string(),
            version: KEY_REVOCATION_VERSION,
            author_address,
            key_id: key_id.to_string(),
            revoked_at,
            reason: normalize_optional(reason),
            chain_id,
            eip712_digest: String::new(),
            signature: String::new(),
        };
        revocation.refresh_eip712_digest()?;
        revocation.validate_unsigned()?;
        Ok(revocation)
    }

    pub fn with_signature(mut self, signature: &str) -> Result<Self> {
        self.signature = normalize_signature(signature)?;
        self.validate_signed()?;
        Ok(self)
    }

    pub fn refresh_eip712_digest(&mut self) -> Result<()> {
        self.eip712_digest = format!("0x{}", hex::encode(self.eip712_digest_bytes()?));
        Ok(())
    }

    pub fn eip712_digest_bytes(&self) -> Result<[u8; 32]> {
        let domain = domain_separator(self.chain_id);
        let struct_hash = keccak_concat(&[
            &keccak(REVOCATION_TYPE.as_bytes()),
            &address_word(&self.author_address)?,
            &keccak(self.key_id.as_bytes()),
            &keccak(self.revoked_at.as_bytes()),
            &keccak(self.reason.as_deref().unwrap_or("").as_bytes()),
        ]);
        Ok(eip712_digest(domain, struct_hash))
    }

    pub fn typed_data(&self) -> Value {
        json!({
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"},
                    {"name": "version", "type": "string"},
                    {"name": "chainId", "type": "uint256"},
                    {"name": "verifyingContract", "type": "address"}
                ],
                "PqcKeyRevocation": [
                    {"name": "author", "type": "address"},
                    {"name": "keyId", "type": "string"},
                    {"name": "revokedAt", "type": "string"},
                    {"name": "reason", "type": "string"}
                ]
            },
            "primaryType": "PqcKeyRevocation",
            "domain": {
                "name": EIP712_DOMAIN_NAME,
                "version": EIP712_DOMAIN_VERSION,
                "chainId": self.chain_id,
                "verifyingContract": EIP712_VERIFYING_CONTRACT
            },
            "message": {
                "author": self.author_address,
                "keyId": self.key_id,
                "revokedAt": self.revoked_at,
                "reason": self.reason.as_deref().unwrap_or("")
            }
        })
    }

    pub fn validate_unsigned(&self) -> Result<()> {
        if self.revocation_type != KEY_REVOCATION_TYPE {
            return Err(SignerError::InvalidBinding(format!(
                "type must be {KEY_REVOCATION_TYPE}"
            )));
        }
        if self.version != KEY_REVOCATION_VERSION {
            return Err(SignerError::InvalidBinding(format!(
                "unsupported revocation version {}",
                self.version
            )));
        }
        validate_address(&self.author_address, "revocation.authorAddress")?;
        if self.key_id.len() != 71 || !self.key_id.starts_with("sha256:") {
            return Err(SignerError::InvalidBinding(
                "keyId must be sha256:<64 hex>".to_string(),
            ));
        }
        parse_rfc3339(&self.revoked_at, "revocation.revokedAt")?;
        if let Some(reason) = &self.reason {
            if reason.is_empty() || reason.len() > MAX_REASON_LEN {
                return Err(SignerError::InvalidBinding(format!(
                    "reason must be 1..={MAX_REASON_LEN} characters"
                )));
            }
        }
        if self.chain_id == 0 {
            return Err(SignerError::InvalidBinding(
                "chainId must be greater than zero".to_string(),
            ));
        }
        let expected = format!("0x{}", hex::encode(self.eip712_digest_bytes()?));
        if self.eip712_digest.is_empty() {
            return Err(SignerError::InvalidBinding(
                "eip712Digest is missing".to_string(),
            ));
        }
        validate_hex32(&self.eip712_digest, "revocation.eip712Digest")?;
        if !self.eip712_digest.eq_ignore_ascii_case(&expected) {
            return Err(SignerError::InvalidBinding(
                "eip712Digest does not match the revocation fields".to_string(),
            ));
        }
        Ok(())
    }

    pub fn validate_signed(&self) -> Result<()> {
        self.validate_unsigned()?;
        let digest = self.eip712_digest_bytes()?;
        verify_wallet_signature(&self.author_address, &digest, &self.signature)
    }

    pub fn revoked_at_time(&self) -> Result<OffsetDateTime> {
        parse_rfc3339(&self.revoked_at, "revocation.revokedAt")
    }

    pub fn revocation_hash(&self) -> Result<String> {
        let bytes = serde_json::to_vec(self)?;
        Ok(format!("sha256:{}", hex::encode(Sha256::digest(bytes))))
    }

    /// Marks the matching trust-store entry revoked. The wallet signature is
    /// checked before any state changes.
    pub fn apply_to_trust_store(&self, store: &mut TrustStore) -> Result<()> {
        self.validate_signed()?;
        let key = store
            .keys
            .iter_mut()
            .find(|key| {
                key.author_address
                    .eq_ignore_ascii_case(&self.author_address)
                    && key.key_id.eq_ignore_ascii_case(&self.key_id)
            })
            .ok_or_else(|| {
                SignerError::Trust(format!(
                    "no key binding for author {} and key {}",
                    self.author_address, self.key_id
                ))
            })?;
        key.revoked = true;
        key.revoked_at = Some(self.revoked_at.clone());
        key.revocation_sha256 = Some(self.revocation_hash()?);
        Ok(())
    }

    pub fn quads(&self) -> Result<Vec<DkgQuad>> {
        self.validate_signed()?;
        let subject = revocation_subject(&self.key_id);
        let json = serde_json::to_string(self)?;
        let mut quads = vec![
            quad(&subject, "pqcKeyRevocation", rdf_literal(&json)),
            quad(
                &subject,
                "pqcRevocationHash",
                rdf_literal(&self.revocation_hash()?),
            ),
            quad(&subject, "pqcAuthor", rdf_literal(&self.author_address)),
            quad(&subject, "pqcKeyId", rdf_literal(&self.key_id)),
            quad(&subject, "pqcRevokedAt", rdf_literal(&self.revoked_at)),
        ];
        if let Some(reason) = &self.reason {
            quads.push(quad(&subject, "pqcRevocationReason", rdf_literal(reason)));
        }
        Ok(quads)
    }

    pub fn subject(&self) -> String {
        revocation_subject(&self.key_id)
    }
}

/// Verifies a 65-byte Ethereum personal/typed-data signature against an
/// EIP-712 digest and the expected author address.
pub fn verify_wallet_signature(
    expected_author: &str,
    digest: &[u8; 32],
    signature: &str,
) -> Result<()> {
    let signature = signature
        .trim()
        .strip_prefix("0x")
        .or_else(|| signature.trim().strip_prefix("0X"))
        .unwrap_or(signature.trim());
    let bytes = hex::decode(signature)
        .map_err(|error| SignerError::InvalidBinding(format!("signature hex: {error}")))?;
    if bytes.len() != 65 {
        return Err(SignerError::InvalidBinding(format!(
            "signature must be 65 bytes, got {}",
            bytes.len()
        )));
    }
    let v = match bytes[64] {
        0 | 1 => bytes[64],
        27 | 28 => bytes[64] - 27,
        other => {
            return Err(SignerError::InvalidBinding(format!(
                "signature recovery byte {other} is not 0/1/27/28"
            )))
        }
    };
    let signature = EcdsaSignature::from_slice(&bytes[..64])
        .map_err(|error| SignerError::InvalidBinding(format!("signature: {error}")))?;
    if signature.normalize_s() != signature {
        return Err(SignerError::InvalidBinding(
            "signature has a non-canonical high S value".to_string(),
        ));
    }
    let recovery_id = RecoveryId::from_byte(v)
        .ok_or_else(|| SignerError::InvalidBinding("invalid recovery id".to_string()))?;
    let verifying_key = VerifyingKey::recover_from_prehash(digest, &signature, recovery_id)
        .map_err(|error| SignerError::InvalidBinding(format!("signature recovery: {error}")))?;
    let recovered = address_from_verifying_key(&verifying_key)?;
    if !recovered.eq_ignore_ascii_case(expected_author) {
        return Err(SignerError::InvalidBinding(format!(
            "wallet signature recovers {recovered}, expected {expected_author}"
        )));
    }
    Ok(())
}

pub fn address_from_verifying_key(key: &VerifyingKey) -> Result<String> {
    let point = key.to_sec1_point(false);
    let bytes = point.as_bytes();
    if bytes.len() != 65 || bytes[0] != 0x04 {
        return Err(SignerError::InvalidBinding(
            "unexpected secp256k1 public key encoding".to_string(),
        ));
    }
    let hash = Keccak256::digest(&bytes[1..]);
    Ok(format!("0x{}", hex::encode(&hash[12..])))
}

fn domain_separator(chain_id: u64) -> [u8; 32] {
    keccak_concat(&[
        &keccak(DOMAIN_TYPE.as_bytes()),
        &keccak(EIP712_DOMAIN_NAME.as_bytes()),
        &keccak(EIP712_DOMAIN_VERSION.as_bytes()),
        &uint_word(chain_id as u128),
        &address_word(EIP712_VERIFYING_CONTRACT).expect("constant zero address"),
    ])
}

fn eip712_digest(domain: [u8; 32], struct_hash: [u8; 32]) -> [u8; 32] {
    let mut buffer = [0u8; 66];
    buffer[0] = 0x19;
    buffer[1] = 0x01;
    buffer[2..34].copy_from_slice(&domain);
    buffer[34..66].copy_from_slice(&struct_hash);
    Keccak256::digest(buffer).into()
}

fn keccak(bytes: &[u8]) -> [u8; 32] {
    Keccak256::digest(bytes).into()
}

fn keccak_concat(parts: &[&[u8; 32]]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn address_word(address: &str) -> Result<[u8; 32]> {
    validate_address(address, "EIP-712 address")?;
    let raw = &address[2..];
    let bytes = hex::decode(raw)
        .map_err(|error| SignerError::InvalidBinding(format!("EIP-712 address: {error}")))?;
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(&bytes);
    Ok(word)
}

fn uint_word(value: u128) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[16..].copy_from_slice(&value.to_be_bytes());
    word
}

fn normalize_signature(signature: &str) -> Result<String> {
    let trimmed = signature.trim();
    let raw = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if raw.len() != 130 || !raw.chars().all(|character| character.is_ascii_hexdigit()) {
        return Err(SignerError::InvalidBinding(
            "signature must be 0x-prefixed 65-byte hex".to_string(),
        ));
    }
    Ok(format!("0x{}", raw.to_ascii_lowercase()))
}

fn normalize_optional(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

pub fn key_binding_subject(key_id: &str) -> String {
    format!(
        "urn:dkg:pqc:keybinding:{}",
        key_id.strip_prefix("sha256:").unwrap_or(key_id)
    )
}

pub fn key_revocation_subject(key_id: &str) -> String {
    format!(
        "urn:dkg:pqc:keyrevocation:{}",
        key_id.strip_prefix("sha256:").unwrap_or(key_id)
    )
}

fn binding_subject(key_id: &str) -> String {
    key_binding_subject(key_id)
}

fn revocation_subject(key_id: &str) -> String {
    key_revocation_subject(key_id)
}

fn quad(subject: &str, predicate: &str, object: String) -> DkgQuad {
    DkgQuad {
        subject: subject.to_string(),
        predicate: format!("{DKG_NS}{predicate}"),
        object,
    }
}

fn rdf_literal(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for character in value.chars() {
        match character {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::ecdsa::SigningKey;

    const TEST_AUTHOR: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
    // Public Anvil/Hardhat test key; never use for real funds.
    const TEST_SECP256K1_KEY: &str =
        "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

    fn test_binding() -> PqcKeyBinding {
        let public_key = vec![0x42u8; Profile::MlDsa65.public_key_len()];
        PqcKeyBinding::new(
            TEST_AUTHOR,
            Profile::MlDsa65,
            &public_key,
            31337,
            Some("2026-01-01T00:00:00Z".to_string()),
            Some("2031-01-01T00:00:00Z".to_string()),
            Some("urn:dkg:pqc:revocation:test".to_string()),
            Some("2026-01-01T00:00:00Z".to_string()),
        )
        .unwrap()
    }

    fn wallet_sign(digest: &[u8; 32]) -> String {
        let key = SigningKey::from_slice(&hex::decode(TEST_SECP256K1_KEY).unwrap()).unwrap();
        let (signature, recovery_id) = key.sign_prehash_recoverable(digest);
        let mut bytes = signature.to_bytes().to_vec();
        bytes.push(recovery_id.to_byte());
        format!("0x{}", hex::encode(bytes))
    }

    #[test]
    fn binding_digest_matches_ethers_v6_vector() {
        // Generated with ethers v6 TypedDataEncoder.hash() from this exact
        // typed data. This locks the manual ABI encoding to the standard.
        assert_eq!(
            test_binding().eip712_digest,
            "0xfca88c9a83aa25d1c1571c0c2f02b0d260907062b3890fd38ecae636398aefc1"
        );
    }

    #[test]
    fn binding_roundtrips_wallet_signature() {
        let binding = test_binding();
        let digest = binding.eip712_digest_bytes().unwrap();
        let signed = binding
            .clone()
            .with_signature(&wallet_sign(&digest))
            .unwrap();
        signed.validate_signed().unwrap();
        assert!(signed.is_active_at(
            OffsetDateTime::parse(
                "2027-01-01T00:00:00Z",
                &time::format_description::well_known::Rfc3339
            )
            .unwrap(),
            Duration::ZERO
        ));
        assert!(!signed.is_active_at(
            OffsetDateTime::parse(
                "2032-01-01T00:00:00Z",
                &time::format_description::well_known::Rfc3339
            )
            .unwrap(),
            Duration::ZERO
        ));
        let trusted = signed.to_trusted_key(Some("test".to_string())).unwrap();
        assert_eq!(trusted.binding_sha256, Some(signed.binding_hash().unwrap()));
        assert_eq!(
            trusted.binding_eip712_digest.as_deref(),
            Some(signed.eip712_digest.as_str())
        );
    }

    #[test]
    fn binding_rejects_high_s_wallet_signature() {
        let binding = test_binding();
        let digest = binding.eip712_digest_bytes().unwrap();
        let key = SigningKey::from_slice(&hex::decode(TEST_SECP256K1_KEY).unwrap()).unwrap();
        let (signature, recovery_id) = key.sign_prehash_recoverable(&digest);
        let low = signature.normalize_s();
        let s_high = -*low.s();
        let high = EcdsaSignature::from_scalars(low.r().to_bytes(), s_high.to_bytes()).unwrap();
        let mut bytes = high.to_bytes().to_vec();
        bytes.push(recovery_id.to_byte());
        let error = binding
            .with_signature(&format!("0x{}", hex::encode(bytes)))
            .unwrap_err()
            .to_string();
        assert!(error.contains("high S"), "{error}");
    }

    #[test]
    fn binding_rejects_wrong_author_and_tampering() {
        let binding = test_binding();
        let signature = wallet_sign(&binding.eip712_digest_bytes().unwrap());
        let signed = binding.with_signature(&signature).unwrap();

        let mut wrong_author = signed.clone();
        wrong_author.author_address = "0x0000000000000000000000000000000000000001".to_string();
        wrong_author.refresh_eip712_digest().unwrap();
        let error = wrong_author.validate_signed().unwrap_err().to_string();
        assert!(error.contains("recovers"), "{error}");

        let mut tampered = signed;
        tampered.valid_until = Some("2032-01-01T00:00:00Z".to_string());
        let error = tampered.validate_signed().unwrap_err().to_string();
        assert!(error.contains("eip712Digest"), "{error}");
    }

    #[test]
    fn revocation_roundtrips_and_revokes_trust_entry() {
        let binding = test_binding()
            .with_signature(&wallet_sign(&test_binding().eip712_digest_bytes().unwrap()))
            .unwrap();
        let mut store = TrustStore::default();
        store.upsert(binding.to_trusted_key(None).unwrap()).unwrap();

        let mut revocation = PqcKeyRevocation::new(
            TEST_AUTHOR,
            &binding.key_id,
            "2028-01-01T00:00:00Z".to_string(),
            Some("rotation".to_string()),
            31337,
        )
        .unwrap();
        revocation.signature = wallet_sign(&revocation.eip712_digest_bytes().unwrap());
        revocation.validate_signed().unwrap();
        revocation.apply_to_trust_store(&mut store).unwrap();
        let key = store.find(TEST_AUTHOR, &binding.key_id).unwrap();
        assert!(key.revoked);
        assert_eq!(key.revoked_at.as_deref(), Some("2028-01-01T00:00:00Z"));
        assert_eq!(
            key.revocation_sha256,
            Some(revocation.revocation_hash().unwrap())
        );
    }

    #[test]
    fn rotation_plan_binds_new_key_and_revokes_old() {
        let old_unsigned = test_binding();
        let old = old_unsigned
            .clone()
            .with_signature(&wallet_sign(&old_unsigned.eip712_digest_bytes().unwrap()))
            .unwrap();
        let new_public_key = vec![0x43u8; Profile::MlDsa65.public_key_len()];
        let (new_binding, revocation) = PqcKeyBinding::rotation_plan(
            &old,
            Profile::MlDsa65,
            &new_public_key,
            Some("2026-06-01T00:00:00Z".to_string()),
            Some("2031-06-01T00:00:00Z".to_string()),
            "2026-06-01T00:00:00Z".to_string(),
            Some("planned rotation".to_string()),
        )
        .unwrap();
        assert_ne!(new_binding.key_id, old.key_id);
        assert_eq!(new_binding.author_address, old.author_address);
        assert_eq!(new_binding.chain_id, old.chain_id);
        assert_eq!(revocation.key_id, old.key_id);
        assert_eq!(
            new_binding.revocation_uri.as_deref(),
            Some(key_revocation_subject(&new_binding.key_id).as_str())
        );
        let signature = wallet_sign(&new_binding.eip712_digest_bytes().unwrap());
        new_binding.validate_signed().unwrap_err();
        new_binding
            .clone()
            .with_signature(&signature)
            .unwrap()
            .validate_signed()
            .unwrap();
        let revocation_signature = wallet_sign(&revocation.eip712_digest_bytes().unwrap());
        revocation
            .with_signature(&revocation_signature)
            .unwrap()
            .validate_signed()
            .unwrap();
    }

    #[test]
    fn future_revocation_preserves_historical_validity() {
        let binding = test_binding();
        let signed = binding
            .clone()
            .with_signature(&wallet_sign(&binding.eip712_digest_bytes().unwrap()))
            .unwrap();
        let mut store = TrustStore::default();
        store.upsert(signed.to_trusted_key(None).unwrap()).unwrap();
        let mut revocation = PqcKeyRevocation::new(
            TEST_AUTHOR,
            &signed.key_id,
            "2027-01-01T00:00:00Z".to_string(),
            None,
            31337,
        )
        .unwrap();
        revocation.signature = wallet_sign(&revocation.eip712_digest_bytes().unwrap());
        revocation.apply_to_trust_store(&mut store).unwrap();
        let key = store.find(TEST_AUTHOR, &signed.key_id).unwrap();

        let before = OffsetDateTime::parse(
            "2026-06-01T00:00:00Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        let after = OffsetDateTime::parse(
            "2028-01-01T00:00:00Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        assert!(key.covers_at(before, Duration::ZERO));
        assert!(!key.covers_at(after, Duration::ZERO));
        assert!(key.is_active(before, Duration::ZERO));
        assert!(!key.is_active(after, Duration::ZERO));
    }

    #[test]
    fn binding_quads_embed_the_signed_json() {
        let signed = test_binding()
            .with_signature(&wallet_sign(&test_binding().eip712_digest_bytes().unwrap()))
            .unwrap();
        let quads = signed.quads().unwrap();
        let embedded = quads
            .iter()
            .find(|quad| quad.predicate.ends_with("pqcKeyBinding"))
            .unwrap();
        let literal: String = serde_json::from_str(&embedded.object).unwrap();
        let value: Value = serde_json::from_str(&literal).unwrap();
        assert_eq!(value["keyId"], signed.key_id);
        assert_eq!(value["signature"], signed.signature);
    }
}
