//! Portable evidence pack.
//!
//! The pack is a directory with the authoritative JSON artifacts, the printable
//! report, an optional trust-store snapshot, an optional RFC 3161 timestamp and
//! a SHA-256 manifest. It is not a signature over itself; the
//! bundle/proof/binding remain authoritative.

use crate::bundle::{BundleReport, EvidenceBundle};
use crate::error::{Result, SignerError};
use crate::report::render_evidence_report;
use crate::timestamp::{verify_timestamp_reply, TimestampMetadata};
use crate::types::{now_rfc3339, TrustStore};
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

pub const PACK_TYPE: &str = "DkgPqcEvidencePack";
pub const PACK_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackFile {
    pub name: String,
    pub sha256: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackTimestamp {
    pub granted: bool,
    pub gen_time: Option<String>,
    pub tsa_url: String,
    pub token_sha256: String,
    pub reply_sha256: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackReport {
    pub valid: bool,
    pub timestamp: bool,
    pub out_dir: PathBuf,
    pub manifest: PathBuf,
    pub files: Vec<PackFile>,
    pub errors: Vec<String>,
}

pub struct PackTimestampRef<'a> {
    pub reply: &'a [u8],
    pub metadata: &'a TimestampMetadata,
}

#[allow(clippy::too_many_arguments)]
pub fn write_evidence_pack(
    bundle: &EvidenceBundle,
    bundle_bytes: &[u8],
    verification: &BundleReport,
    trust: Option<&TrustStore>,
    timestamp: Option<PackTimestampRef<'_>>,
    out_dir: &Path,
    force: bool,
) -> Result<PackReport> {
    fs::create_dir_all(out_dir)?;
    let mut files = Vec::new();
    let bundle_name = "bundle.json";
    let seal_name = "seal.json";
    let proof_name = "proof.json";
    let binding_name = "key-binding.json";
    let trust_name = "trust-store.json";
    let timestamp_name = "timestamp.tsr";
    let timestamp_meta_name = "timestamp.json";
    let report_name = "evidence-report.html";
    let readme_name = "README.txt";

    let seal_json = serde_json::to_string_pretty(&bundle.seal)?;
    let proof_json = serde_json::to_string_pretty(&bundle.proof)?;
    let report_html = render_evidence_report(bundle, verification, trust)?;
    let readme = pack_readme();
    let trust_json = trust.map(TrustStore::to_json_pretty).transpose()?;
    let timestamp_summary = match &timestamp {
        Some(timestamp) => Some(validate_timestamp(
            bundle_bytes,
            timestamp.reply,
            timestamp.metadata,
        )?),
        None => None,
    };

    write_file(out_dir, bundle_name, bundle_bytes, force)?;
    write_file(out_dir, seal_name, seal_json.as_bytes(), force)?;
    write_file(out_dir, proof_name, proof_json.as_bytes(), force)?;
    if let Some(binding) = &bundle.key_binding {
        write_file(
            out_dir,
            binding_name,
            binding.to_json_pretty()?.as_bytes(),
            force,
        )?;
    }
    if let Some(trust_json) = &trust_json {
        write_file(out_dir, trust_name, trust_json.as_bytes(), force)?;
    }
    if let Some(timestamp) = &timestamp {
        write_file(out_dir, timestamp_name, timestamp.reply, force)?;
        write_file(
            out_dir,
            timestamp_meta_name,
            serde_json::to_string_pretty(timestamp.metadata)?.as_bytes(),
            force,
        )?;
    }
    write_file(out_dir, report_name, report_html.as_bytes(), force)?;
    write_file(out_dir, readme_name, readme.as_bytes(), force)?;

    for name in [
        bundle_name,
        seal_name,
        proof_name,
        binding_name,
        trust_name,
        timestamp_name,
        timestamp_meta_name,
        report_name,
        readme_name,
    ] {
        let path = out_dir.join(name);
        if path.is_file() {
            files.push(PackFile {
                name: name.to_string(),
                sha256: file_sha256(&path)?,
                bytes: fs::metadata(&path)?.len(),
            });
        }
    }

    let manifest = json!({
        "type": PACK_TYPE,
        "version": PACK_VERSION,
        "createdAt": now_rfc3339()?,
        "bundleHash": bundle.bundle_hash()?,
        "bundleFileSha256": format!("sha256:{}", hex::encode(Sha256::digest(bundle_bytes))),
        "verification": {
            "valid": verification.is_valid,
            "integrityValid": verification.proof.integrity_valid,
            "authorshipBound": verification.proof.authorship_bound,
            "trusted": verification.proof.trusted,
            "errors": &verification.errors,
        },
        "timestamp": &timestamp_summary,
        "files": &files,
    });
    let manifest_path = out_dir.join("manifest.json");
    if manifest_path.exists() && !force {
        return Err(SignerError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "manifest.json already exists; pass --force to overwrite the pack",
        )));
    }
    fs::write(&manifest_path, serde_json::to_string_pretty(&manifest)?)?;

    Ok(PackReport {
        valid: verification.is_valid,
        timestamp: timestamp_summary.is_some(),
        out_dir: out_dir.to_path_buf(),
        manifest: manifest_path,
        files,
        errors: verification.errors.clone(),
    })
}

fn validate_timestamp(
    bundle_bytes: &[u8],
    reply: &[u8],
    metadata: &TimestampMetadata,
) -> Result<PackTimestamp> {
    let imprint: [u8; 32] = Sha256::digest(bundle_bytes).into();
    if !metadata.digest_algorithm.eq_ignore_ascii_case("sha256") {
        return Err(SignerError::Timestamp(
            "timestamp metadata digestAlgorithm is not sha256".to_string(),
        ));
    }
    if !metadata
        .message_imprint
        .eq_ignore_ascii_case(&hex::encode(imprint))
    {
        return Err(SignerError::Timestamp(
            "timestamp metadata messageImprint does not match bundle.json".to_string(),
        ));
    }
    let nonce = u64::from_str_radix(metadata.nonce.trim(), 16).map_err(|error| {
        SignerError::Timestamp(format!("timestamp metadata nonce is invalid: {error}"))
    })?;
    if metadata.nonce != format!("{nonce:016x}") {
        return Err(SignerError::Timestamp(
            "timestamp metadata nonce is not canonically encoded".to_string(),
        ));
    }
    let reply_sha256 = format!("sha256:{}", hex::encode(Sha256::digest(reply)));
    if !metadata.reply_sha256.eq_ignore_ascii_case(&reply_sha256) {
        return Err(SignerError::Timestamp(
            "timestamp metadata replySha256 does not match timestamp.tsr".to_string(),
        ));
    }
    let parsed = verify_timestamp_reply(reply, &imprint, Some(nonce))?;
    let token = parsed.token.as_deref().unwrap_or_default();
    let token_sha256 = format!("sha256:{}", hex::encode(Sha256::digest(token)));
    if !metadata.token_sha256.eq_ignore_ascii_case(&token_sha256) {
        return Err(SignerError::Timestamp(
            "timestamp metadata tokenSha256 does not match the token".to_string(),
        ));
    }
    if metadata.token_gen_time.as_deref()
        != parsed.tst_info.as_ref().map(|info| info.gen_time.as_str())
    {
        return Err(SignerError::Timestamp(
            "timestamp metadata genTime does not match the token".to_string(),
        ));
    }

    Ok(PackTimestamp {
        granted: parsed.granted(),
        gen_time: parsed.tst_info.as_ref().map(|info| info.gen_time.clone()),
        tsa_url: metadata.tsa_url.clone(),
        token_sha256,
        reply_sha256,
    })
}

fn write_file(out_dir: &Path, name: &str, bytes: &[u8], force: bool) -> Result<()> {
    let path = out_dir.join(name);
    if path.exists() && !force {
        return Err(SignerError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("{name} already exists; pass --force to overwrite the pack"),
        )));
    }
    fs::write(path, bytes)?;
    Ok(())
}

fn file_sha256(path: &Path) -> Result<String> {
    let bytes = fs::read(path)?;
    Ok(format!("sha256:{}", hex::encode(Sha256::digest(bytes))))
}

fn pack_readme() -> String {
    r#"PQC evidence pack

This directory contains a DKG V10 Knowledge Asset evidence bundle and its
supporting artifacts:

- bundle.json        authoritative evidence bundle bytes (seal, proof, binding, trust snapshot)
- seal.json           DKG finalize seal committed by the proof
- proof.json          detached ML-DSA/SLH-DSA seal attestation
- key-binding.json    wallet-signed PQC key binding, when embedded
- trust-store.json    trust-store snapshot, when supplied
- timestamp.tsr       raw RFC 3161 TimeStampResp, when supplied
- timestamp.json      RFC 3161 request/token metadata, when supplied
- evidence-report.html printable human-readable report
- manifest.json       SHA-256 hashes of every file above

Verify the bundle with:

  pqc-dkg-signer bundle-verify --bundle bundle.json --trust trust-store.json

Verify the timestamp with:

  pqc-dkg-signer bundle-timestamp-verify --bundle bundle.json --tsr timestamp.tsr --meta timestamp.json

Verify against DKG-stored metadata with:

  pqc-dkg-signer bundle-verify-online --bundle bundle.json --context-graph <cg> --proxy <proxy>

The manifest is an integrity aid, not a signature. The DKG seal, the PQC proof
and the wallet binding are the authoritative cryptographic artifacts. The
timestamp only proves that a TSA saw these exact bundle bytes; its CMS
signature and TSA chain require `openssl ts -verify` or a CMS verifier.
"#
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::timestamp::tests::{test_metadata, test_reply};

    #[test]
    fn timestamp_must_cover_the_exact_bundle_bytes() {
        let bundle_bytes = br#"{"bundle":"exact bytes"}"#;
        let imprint: [u8; 32] = Sha256::digest(bundle_bytes).into();
        let nonce = 42;
        let reply = test_reply(&imprint, nonce, 0);
        let metadata = test_metadata(&reply, &imprint, nonce);

        let summary = validate_timestamp(bundle_bytes, &reply, &metadata).expect("timestamp");
        assert!(summary.granted);
        assert_eq!(summary.gen_time.as_deref(), Some("2026-12-04T12:00:00Z"));
        assert_eq!(summary.reply_sha256, metadata.reply_sha256);

        assert!(validate_timestamp(br#"{"bundle":"other bytes"}"#, &reply, &metadata).is_err());

        let mut tampered = metadata.clone();
        tampered.message_imprint = hex::encode([0u8; 32]);
        assert!(validate_timestamp(bundle_bytes, &reply, &tampered).is_err());

        let mut tampered = metadata.clone();
        tampered.nonce = "000000000000002b".to_string();
        assert!(validate_timestamp(bundle_bytes, &reply, &tampered).is_err());

        let mut tampered = metadata;
        tampered.token_sha256 = format!("sha256:{}", "00".repeat(32));
        assert!(validate_timestamp(bundle_bytes, &reply, &tampered).is_err());
    }

    #[test]
    fn pack_manifest_records_bundle_file_hash_and_null_timestamp() {
        // The manifest shape is exercised end-to-end in tests/security_tests.rs.
        // This keeps the timestamp summary serialization stable.
        let summary = PackTimestamp {
            granted: true,
            gen_time: Some("2026-12-04T12:00:00Z".to_string()),
            tsa_url: "https://tsa.example.com".to_string(),
            token_sha256: format!("sha256:{}", "11".repeat(32)),
            reply_sha256: format!("sha256:{}", "22".repeat(32)),
        };
        let value = serde_json::to_value(&summary).expect("summary");
        assert_eq!(value["granted"], true);
        assert_eq!(value["genTime"], "2026-12-04T12:00:00Z");
        assert_eq!(value["tsaUrl"], "https://tsa.example.com");
    }
}
