use crate::binding::PqcKeyBinding;
use crate::error::{Result, SignerError};
use crate::types::{
    decode_b64, key_id_for, now_rfc3339, parse_rfc3339, DkgSeal, PqcSealAttestation, TrustStore,
    TrustedKey, VerificationPolicy, VerificationReport,
};
use crate::verify_attestation;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const BUNDLE_TYPE: &str = "DkgPqcEvidenceBundle";
pub const BUNDLE_VERSION: u32 = 1;

/// A presentation/evidence container for the companion proof Knowledge Asset.
/// The proof itself is authoritative; the bundle's data reference must match
/// the signed DKG seal. The bundle is not a replacement for an on-chain root.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceBundle {
    #[serde(rename = "type")]
    pub bundle_type: String,
    pub version: u32,
    pub created_at: String,
    pub data: EvidenceDataRef,
    pub seal: DkgSeal,
    pub proof: PqcSealAttestation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_binding: Option<PqcKeyBinding>,
    #[serde(default)]
    pub trust: Option<TrustSnapshot>,
    #[serde(default)]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceDataRef {
    #[serde(default)]
    pub ual: Option<String>,
    #[serde(default)]
    pub ka_name: Option<String>,
    pub context_graph_id: String,
    pub merkle_root: String,
    pub author_address: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustSnapshot {
    pub author_address: String,
    pub key_id: String,
    pub profile: String,
    pub public_key_sha256: String,
    #[serde(default)]
    pub valid_from: Option<String>,
    #[serde(default)]
    pub valid_until: Option<String>,
    pub revoked: bool,
    #[serde(default)]
    pub trust_store_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_eip712_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BundleReport {
    pub is_valid: bool,
    pub proof: VerificationReport,
    pub errors: Vec<String>,
}

impl EvidenceBundle {
    pub fn new(
        seal: DkgSeal,
        proof: PqcSealAttestation,
        ual: Option<String>,
        trust_snapshot: Option<TrustSnapshot>,
        notes: Option<String>,
    ) -> Result<Self> {
        let seal = seal.normalize()?;
        proof.validate_shape()?;
        Ok(Self {
            bundle_type: BUNDLE_TYPE.to_string(),
            version: BUNDLE_VERSION,
            created_at: now_rfc3339()?,
            data: EvidenceDataRef {
                ual,
                ka_name: seal.ka_name.clone(),
                context_graph_id: seal.context_graph_id.clone(),
                merkle_root: seal.merkle_root.clone(),
                author_address: seal.author_address.clone(),
            },
            seal,
            proof,
            key_binding: None,
            trust: trust_snapshot,
            notes,
        })
    }

    /// Embeds a wallet-signed key binding after checking that it is active at
    /// the proof creation time and matches the proof's author and PQC key.
    pub fn with_key_binding(mut self, binding: PqcKeyBinding) -> Result<Self> {
        binding.validate_signed()?;
        let created = parse_rfc3339(&self.proof.created, "proof.created")?;
        if !binding.is_active_at(created, VerificationPolicy::default().clock_skew) {
            return Err(SignerError::InvalidBinding(
                "key binding was not active when the proof was created".to_string(),
            ));
        }
        if !binding
            .author_address
            .eq_ignore_ascii_case(&self.proof.author_address)
        {
            return Err(SignerError::InvalidBinding(
                "key binding author does not match the proof author".to_string(),
            ));
        }
        if !binding.key_id.eq_ignore_ascii_case(&self.proof.key_id) {
            return Err(SignerError::InvalidBinding(
                "key binding keyId does not match the proof".to_string(),
            ));
        }
        if binding.profile != self.proof.profile {
            return Err(SignerError::InvalidBinding(
                "key binding profile does not match the proof".to_string(),
            ));
        }
        if binding.public_key_bytes()? != decode_b64(&self.proof.public_key, "proof.publicKey")? {
            return Err(SignerError::InvalidBinding(
                "key binding public key does not match the proof".to_string(),
            ));
        }
        self.key_binding = Some(binding);
        Ok(self)
    }

    pub fn to_json_pretty(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn bundle_hash(&self) -> Result<String> {
        let bytes = serde_json::to_vec(self)?;
        Ok(format!("sha256:{}", hex::encode(Sha256::digest(bytes))))
    }

    pub fn verify(&self, policy: &VerificationPolicy, trust: Option<&TrustStore>) -> BundleReport {
        let proof = verify_attestation(&self.proof, &self.seal, policy, trust);
        let mut errors = proof.errors.clone();

        if self.bundle_type != BUNDLE_TYPE {
            errors.push(format!("unsupported bundle type {}", self.bundle_type));
        }
        if self.version != BUNDLE_VERSION {
            errors.push(format!("unsupported bundle version {}", self.version));
        }
        if !self.data.context_graph_id.eq(&self.seal.context_graph_id) {
            errors.push("bundle data contextGraphId does not match the seal".to_string());
        }
        if !self
            .data
            .merkle_root
            .eq_ignore_ascii_case(&self.seal.merkle_root)
        {
            errors.push("bundle data merkleRoot does not match the seal".to_string());
        }
        if !self
            .data
            .author_address
            .eq_ignore_ascii_case(&self.seal.author_address)
        {
            errors.push("bundle data authorAddress does not match the seal".to_string());
        }
        if self.data.ka_name != self.seal.ka_name {
            errors.push("bundle data kaName does not match the seal".to_string());
        }

        if let Some(snapshot) = &self.trust {
            if !snapshot
                .author_address
                .eq_ignore_ascii_case(&self.seal.author_address)
            {
                errors.push("trust snapshot author does not match the seal".to_string());
            }
            if !snapshot.key_id.eq_ignore_ascii_case(&self.proof.key_id) {
                errors.push("trust snapshot keyId does not match the proof".to_string());
            }
            if snapshot.profile != self.proof.profile {
                errors.push("trust snapshot profile does not match the proof".to_string());
            }
            match decode_b64(&self.proof.public_key, "proof.publicKey") {
                Ok(public_key) => {
                    let hash = format!("sha256:{}", hex::encode(Sha256::digest(public_key)));
                    if hash != snapshot.public_key_sha256 {
                        errors.push("trust snapshot public key hash does not match".to_string());
                    }
                }
                Err(error) => errors.push(error.to_string()),
            }
            if let Some(expected_store_hash) = &snapshot.trust_store_sha256 {
                // The proof policy already fails closed when a binding is
                // required. Without a trust store this is an explicit
                // integrity-only check, so the snapshot is advisory.
                if let Some(store) = trust {
                    match store.canonical_hash() {
                        Ok(actual) if actual == *expected_store_hash => {}
                        Ok(_) => errors.push(
                            "bundle trust snapshot was created with a different trust store"
                                .to_string(),
                        ),
                        Err(error) => errors.push(error.to_string()),
                    }
                }
            }
        }

        if let Some(binding) = &self.key_binding {
            if let Err(error) = binding.validate_signed() {
                errors.push(format!("key binding signature is invalid: {error}"));
            }
            if !binding
                .author_address
                .eq_ignore_ascii_case(&self.seal.author_address)
            {
                errors.push("key binding author does not match the seal".to_string());
            }
            if !binding.key_id.eq_ignore_ascii_case(&self.proof.key_id) {
                errors.push("key binding keyId does not match the proof".to_string());
            }
            if binding.profile != self.proof.profile {
                errors.push("key binding profile does not match the proof".to_string());
            }
            match (
                binding.public_key_bytes(),
                decode_b64(&self.proof.public_key, "proof.publicKey"),
            ) {
                (Ok(bound), Ok(proof_key)) if bound == proof_key => {}
                (Ok(_), Ok(_)) => {
                    errors.push("key binding public key does not match the proof".to_string())
                }
                (Err(error), _) | (_, Err(error)) => errors.push(error.to_string()),
            }
            match parse_rfc3339(&self.proof.created, "proof.created") {
                Ok(created) => {
                    if !binding.is_active_at(created, policy.clock_skew) {
                        errors.push(
                            "key binding was not active when the proof was created".to_string(),
                        );
                    }
                }
                Err(error) => errors.push(error.to_string()),
            }
            if let Some(snapshot) = &self.trust {
                match binding.binding_hash() {
                    Ok(hash) => {
                        if let Some(expected) = &snapshot.binding_sha256 {
                            if !hash.eq_ignore_ascii_case(expected) {
                                errors.push(
                                    "key binding hash does not match the trust snapshot"
                                        .to_string(),
                                );
                            }
                        }
                        if snapshot.binding_sha256.is_none() {
                            errors.push(
                                "trust snapshot does not record the embedded key binding hash"
                                    .to_string(),
                            );
                        }
                    }
                    Err(error) => errors.push(error.to_string()),
                }
                if let Some(expected) = &snapshot.binding_eip712_digest {
                    if !binding.eip712_digest.eq_ignore_ascii_case(expected) {
                        errors.push(
                            "key binding EIP-712 digest does not match the trust snapshot"
                                .to_string(),
                        );
                    }
                }
            }
        } else if let Some(snapshot) = &self.trust {
            if snapshot.binding_sha256.is_some() || snapshot.binding_eip712_digest.is_some() {
                errors.push(
                    "bundle trust snapshot references a key binding but the bundle does not embed it"
                        .to_string(),
                );
            }
        }

        BundleReport {
            is_valid: proof.is_valid && errors.is_empty(),
            proof,
            errors,
        }
    }
}

impl TrustSnapshot {
    pub fn from_trusted_key(key: &TrustedKey, trust_store_sha256: Option<String>) -> Result<Self> {
        key.validate()?;
        Ok(Self {
            author_address: key.author_address.clone(),
            key_id: key.key_id.clone(),
            profile: key.profile.clone(),
            public_key_sha256: key.public_key_sha256()?,
            valid_from: key.valid_from.clone(),
            valid_until: key.valid_until.clone(),
            revoked: key.revoked,
            trust_store_sha256,
            binding_sha256: key.binding_sha256.clone(),
            binding_eip712_digest: key.binding_eip712_digest.clone(),
            revoked_at: key.revoked_at.clone(),
            revocation_sha256: key.revocation_sha256.clone(),
        })
    }
}

pub fn data_ref_matches_proof(data: &EvidenceDataRef, proof: &PqcSealAttestation) -> bool {
    data.context_graph_id == proof.context_graph_id
        && data.merkle_root.eq_ignore_ascii_case(&proof.merkle_root)
        && data
            .author_address
            .eq_ignore_ascii_case(&proof.author_address)
        && data.ka_name == proof.ka_name
}

pub fn public_key_hash_from_attestation(proof: &PqcSealAttestation) -> Result<String> {
    let public_key = decode_b64(&proof.public_key, "proof.publicKey")?;
    Ok(format!(
        "sha256:{}",
        hex::encode(Sha256::digest(public_key))
    ))
}

pub fn proof_key_id_is_consistent(proof: &PqcSealAttestation) -> Result<bool> {
    let profile = proof.profile()?;
    let public_key = decode_b64(&proof.public_key, "proof.publicKey")?;
    Ok(key_id_for(profile, &public_key) == proof.key_id)
}

pub fn validate_bundle_reference(data: &EvidenceDataRef, proof: &PqcSealAttestation) -> Result<()> {
    if data_ref_matches_proof(data, proof) {
        Ok(())
    } else {
        Err(SignerError::InvalidAttestation(
            "evidence data reference does not match the PQC proof".to_string(),
        ))
    }
}
