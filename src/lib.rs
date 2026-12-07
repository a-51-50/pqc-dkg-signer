#![deny(unsafe_code)]
//! DKG-native post-quantum seal attestations.
//!
//! The signer deliberately does **not** re-canonicalize arbitrary JSON-LD.
//! DKG V10 already commits the Knowledge Asset through its n-quads Merkle root
//! and its EIP-712 author attestation. This crate adds a detached ML-DSA-65
//! (and optionally SLH-DSA-128s) co-signature over that digest and its DKG
//! context. The proof is intended to live in a companion evidence bundle or a
//! later DKG seal extension, never inside the Merkle root it signs.

pub mod binding;
pub mod bundle;
pub mod dkg;
pub mod dkg_verify;
mod dpapi;
pub mod error;
pub mod http_client;
pub mod keyfile;
pub mod keys;
pub mod onchain;
pub mod pack;
pub mod remote;
pub mod report;
pub mod timestamp;
pub mod types;

pub use binding::{
    verify_wallet_signature, PqcKeyBinding, PqcKeyRevocation, EIP712_DOMAIN_NAME,
    EIP712_DOMAIN_VERSION, EIP712_VERIFYING_CONTRACT, KEY_BINDING_TYPE, KEY_BINDING_VERSION,
    KEY_REVOCATION_TYPE, KEY_REVOCATION_VERSION,
};
pub use bundle::{
    data_ref_matches_proof, proof_key_id_is_consistent, public_key_hash_from_attestation,
    validate_bundle_reference, BundleReport, EvidenceBundle, EvidenceDataRef, TrustSnapshot,
    BUNDLE_TYPE, BUNDLE_VERSION,
};
pub use dkg::{
    publish_async, publish_bundle, publish_plan, CompanionPlan, CompanionUrls, DkgQuad,
    PublishConfig, PublishReport, DEFAULT_PROXY_URL,
};
pub use dkg_verify::{
    public_merkle_root_v10, structured_merkle_root_v10, triple_leaf_v10, verify_merkle_root_v10,
    DkgAuthorAttestation, DkgQuadTerms, AUTHOR_ATTESTATION_DOMAIN_NAME,
    AUTHOR_ATTESTATION_DOMAIN_VERSION, AUTHOR_SCHEME_VERSION_V1,
};
pub use error::{Result, SignerError};
pub use http_client::{
    build_proxy_http_client, build_public_https_client, install_default_provider, PROXY_CA_ENV,
    PROXY_IDENTITY_ENV,
};
pub use keyfile::KeyFile;
pub use keys::PqcKeyPair;
pub use onchain::{
    verify_created_event, verify_onchain, CreatedEventReport, OnchainConfig, OnchainReport,
};
pub use pack::{
    sign_manifest, verify_evidence_pack, verify_manifest_signature, write_evidence_pack,
    ManifestSignature, PackFile, PackReport, PackTimestamp, PackTimestampRef, PackVerifyReport,
    MANIFEST_SIGNATURE_TYPE, MANIFEST_SIGNATURE_VERSION, PACK_TYPE, PACK_VERSION,
};
pub use remote::{
    fetch_author_signature, fetch_ka_quads, fetch_key_binding, fetch_key_revocation,
    ka_number_from_reserved, RemoteConfig,
};
pub use report::render_evidence_report;
pub use timestamp::{
    build_timestamp_request, parse_timestamp_reply, validate_tsa_url, verify_timestamp_reply,
    verify_timestamp_with_openssl, ParsedTimestampReply, TimestampClient, TimestampMetadata,
    TimestampOutcome, TstInfo, TIMESTAMP_METADATA_TYPE, TIMESTAMP_METADATA_VERSION,
    TIMESTAMP_QUERY_CONTENT_TYPE, TIMESTAMP_REPLY_CONTENT_TYPE,
};
pub use types::{
    key_id_for, now_rfc3339, parse_rfc3339, supported_profiles, DkgSeal, PqcSealAttestation,
    Profile, SignOptions, TrustStore, TrustedKey, VerificationPolicy, VerificationReport,
    ATTESTATION_TYPE, ATTESTATION_VERSION, DEFAULT_DOMAIN,
};

use rand_core::{OsRng, RngCore};
use time::OffsetDateTime;
use zeroize::Zeroizing;

/// Signs a DKG V10 finalize response. The returned proof is detached: callers
/// should put it in an evidence bundle or another DKG record, not mutate the
/// sealed asset.
pub fn sign_seal(
    seal: &DkgSeal,
    keypair: &PqcKeyPair,
    options: &SignOptions,
) -> Result<PqcSealAttestation> {
    let seal = seal.normalize()?;
    let profile = keypair.profile();
    let domain = options
        .domain
        .clone()
        .unwrap_or_else(|| DEFAULT_DOMAIN.to_string());
    if domain.is_empty() || domain.len() > types::MAX_DOMAIN_LEN {
        return Err(SignerError::InvalidAttestation(format!(
            "domain must be 1..={} characters",
            types::MAX_DOMAIN_LEN
        )));
    }

    let created = options.created.clone().unwrap_or(now_rfc3339()?);
    let created_time = parse_rfc3339(&created, "created")?;
    let expires = options.expires.clone();
    if let Some(expires) = &expires {
        let expires_time = parse_rfc3339(expires, "expires")?;
        if expires_time <= created_time {
            return Err(SignerError::InvalidAttestation(
                "expires must be later than created".to_string(),
            ));
        }
    }

    let nonce = match options.nonce.as_deref() {
        Some(nonce) => {
            let nonce = nonce.trim().to_ascii_lowercase();
            if nonce.is_empty()
                || nonce.len() > 128
                || !nonce.chars().all(|c| c.is_ascii_hexdigit())
            {
                return Err(SignerError::InvalidAttestation(
                    "nonce must be 1..=128 hex characters".to_string(),
                ));
            }
            Some(nonce)
        }
        None => {
            let mut bytes = [0u8; 16];
            OsRng.fill_bytes(&mut bytes);
            Some(hex::encode(bytes))
        }
    };

    let public_key = Zeroizing::new(keypair.public_key_bytes());
    let mut attestation = PqcSealAttestation {
        attestation_type: ATTESTATION_TYPE.to_string(),
        version: ATTESTATION_VERSION,
        domain,
        profile: profile.as_str().to_string(),
        key_id: keypair.key_id(),
        author_address: seal.author_address.clone(),
        chain_id: seal.chain_id,
        kav10_address: seal.kav10_address.clone(),
        context_graph_id: seal.context_graph_id.clone(),
        ka_name: seal.ka_name.clone(),
        reserved_ka_id: seal.reserved_ka_id.clone(),
        scheme_version: seal.scheme_version,
        merkle_root: seal.merkle_root.clone(),
        eip712_digest: seal.eip712_digest.clone(),
        created,
        expires,
        nonce,
        public_key: types::encode_b64(&public_key),
        signature: String::new(),
    };

    // Validate everything except the not-yet-created signature.
    attestation.validate_common()?;
    let signing_bytes = attestation.canonical_signing_bytes()?;
    let signature = keypair.sign(&signing_bytes)?;
    attestation.signature = types::encode_b64(&signature);
    attestation.validate_shape()?;
    Ok(attestation)
}

/// Verifies the detached PQC seal against the expected DKG seal and a trust
/// policy. `is_valid` is true only when the signature, the expected DKG fields,
/// the profile policy, the expiry policy and (by default) the key binding all
/// pass.
pub fn verify_attestation(
    attestation: &PqcSealAttestation,
    expected_seal: &DkgSeal,
    policy: &VerificationPolicy,
    trust: Option<&TrustStore>,
) -> VerificationReport {
    let mut report = VerificationReport::new();
    report.profile = attestation.profile.clone();
    report.key_id = attestation.key_id.clone();

    if let Err(error) = attestation.validate_shape() {
        report.error(error.to_string());
        return report.finish();
    }
    let profile = match attestation.profile() {
        Ok(profile) => profile,
        Err(error) => {
            report.error(error.to_string());
            return report.finish();
        }
    };
    if !policy.allowed_profiles.contains(&profile) {
        report.error(format!(
            "profile {} is not allowed by policy",
            profile.as_str()
        ));
    }

    let expected = match expected_seal.normalize() {
        Ok(seal) => seal,
        Err(error) => {
            report.error(error.to_string());
            return report.finish();
        }
    };

    let expected_author = policy
        .expected_author
        .as_deref()
        .unwrap_or(&expected.author_address);
    if !attestation
        .author_address
        .eq_ignore_ascii_case(expected_author)
    {
        report.error("authorAddress does not match the expected DKG author");
    }

    let expected_chain_id = policy.expected_chain_id.unwrap_or(expected.chain_id);
    if attestation.chain_id != expected_chain_id {
        report.error("chainId does not match the expected chain");
    }

    let expected_kav = policy
        .expected_kav10_address
        .as_deref()
        .unwrap_or(&expected.kav10_address);
    if !attestation.kav10_address.eq_ignore_ascii_case(expected_kav) {
        report.error("kav10Address does not match the expected contract");
    }

    let expected_context_graph = policy
        .expected_context_graph_id
        .as_deref()
        .unwrap_or(&expected.context_graph_id);
    if attestation.context_graph_id != expected_context_graph {
        report.error("contextGraphId does not match the expected context graph");
    }

    if !attestation
        .merkle_root
        .eq_ignore_ascii_case(&expected.merkle_root)
    {
        report.error("merkleRoot does not match the finalized DKG seal");
    }
    if !attestation
        .eip712_digest
        .eq_ignore_ascii_case(&expected.eip712_digest)
    {
        report.error("eip712Digest does not match the finalized DKG seal");
    }
    if attestation.reserved_ka_id != expected.reserved_ka_id {
        report.error("reservedKaId does not match the finalized DKG seal");
    }
    if attestation.scheme_version != expected.scheme_version {
        report.error("schemeVersion does not match the finalized DKG seal");
    }
    if attestation.ka_name != expected.ka_name {
        report.error("kaName does not match the finalized DKG seal");
    }

    let now = OffsetDateTime::now_utc();
    let skew = policy.clock_skew;
    if policy.check_expiry {
        if let Ok(created) = parse_rfc3339(&attestation.created, "created") {
            if created > now + time::Duration::seconds(skew.as_secs() as i64) {
                report.error("created is in the future");
            }
        }
        if let Some(expires) = &attestation.expires {
            if let Ok(expires) = parse_rfc3339(expires, "expires") {
                if now - time::Duration::seconds(skew.as_secs() as i64) > expires {
                    report.error("attestation has expired");
                }
            }
        }
    }

    let public_key = match types::decode_b64(&attestation.public_key, "publicKey") {
        Ok(public_key) => public_key,
        Err(error) => {
            report.error(error.to_string());
            return report.finish();
        }
    };
    if key_id_for(profile, &public_key) != attestation.key_id {
        report.error("keyId does not match the public key");
    }

    let signature = match types::decode_b64(&attestation.signature, "signature") {
        Ok(signature) => signature,
        Err(error) => {
            report.error(error.to_string());
            return report.finish();
        }
    };
    let signing_bytes = match attestation.canonical_signing_bytes() {
        Ok(bytes) => bytes,
        Err(error) => {
            report.error(error.to_string());
            return report.finish();
        }
    };
    match PqcKeyPair::verify(profile, &public_key, &signing_bytes, &signature) {
        Ok(true) => {}
        Ok(false) => report.error("PQC signature verification failed"),
        Err(error) => report.error(error.to_string()),
    }

    if report.errors.is_empty() {
        report.integrity_valid = true;
    }

    if policy.require_key_binding {
        match trust {
            Some(trust) => match trust.find(&attestation.author_address, &attestation.key_id) {
                Some(trusted_key) => {
                    let mut binding_ok = true;
                    if !trusted_key
                        .author_address
                        .eq_ignore_ascii_case(&attestation.author_address)
                    {
                        binding_ok = false;
                        report.error("trusted key author does not match the attestation");
                    }
                    if !trusted_key.key_id.eq_ignore_ascii_case(&attestation.key_id) {
                        binding_ok = false;
                        report.error("trusted keyId does not match the attestation");
                    }
                    if trusted_key.profile != attestation.profile {
                        binding_ok = false;
                        report.error("trusted key profile does not match the attestation");
                    }
                    if let Some(binding_chain_id) = trusted_key.chain_id {
                        if binding_chain_id != expected_seal.chain_id {
                            binding_ok = false;
                            report.error("trusted key binding chainId does not match the seal");
                        }
                    }
                    match types::decode_b64(&trusted_key.public_key, "trustedKey.publicKey") {
                        Ok(trusted_public_key) if trusted_public_key == public_key => {}
                        Ok(_) => {
                            binding_ok = false;
                            report.error("trusted public key does not match the attestation");
                        }
                        Err(error) => {
                            binding_ok = false;
                            report.error(error.to_string());
                        }
                    }
                    if !trusted_key.is_active(now, policy.clock_skew) {
                        binding_ok = false;
                        report.error("trusted key is revoked or outside its validity window");
                    }
                    report.authorship_bound = binding_ok;
                    report.trusted = binding_ok;
                }
                None => {
                    report.error("no trusted key binding for author/keyId");
                }
            },
            None => {
                report.error("key binding is required, but no trust store was supplied");
            }
        }
    } else {
        report.authorship_bound = true;
        report.trusted = true;
    }

    report.finish()
}
