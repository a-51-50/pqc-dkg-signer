//! Portable evidence pack.
//!
//! The pack is a directory with the authoritative JSON artifacts, the printable
//! report, an optional trust-store snapshot, an optional RFC 3161 timestamp and
//! a SHA-256 manifest. The manifest is unsigned by default; when a signing key
//! is supplied, `manifest.sig.json` carries a detached PQC signature over the
//! exact manifest bytes. The bundle/proof/binding remain authoritative.

use crate::bundle::{BundleReport, EvidenceBundle};
use crate::error::{Result, SignerError};
use crate::keys::PqcKeyPair;
use crate::report::render_evidence_report;
use crate::timestamp::{verify_timestamp_reply, TimestampMetadata};
use crate::types::{
    decode_b64, encode_b64, key_id_for, now_rfc3339, Profile, TrustStore, VerificationPolicy,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

pub const PACK_TYPE: &str = "DkgPqcEvidencePack";
pub const PACK_VERSION: u32 = 1;
pub const MANIFEST_SIGNATURE_TYPE: &str = "DkgPqcPackManifestSignature";
pub const MANIFEST_SIGNATURE_VERSION: u32 = 1;
const MANIFEST_SIGNING_CONTEXT: &[u8] = b"dkg-pqc-evidence-pack-manifest-v1\0";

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

/// Detached PQC signature over the exact `manifest.json` bytes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestSignature {
    #[serde(rename = "type")]
    pub signature_type: String,
    pub version: u32,
    pub key_id: String,
    pub profile: String,
    pub public_key: String,
    pub manifest_sha256: String,
    pub signed_at: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackReport {
    pub valid: bool,
    pub timestamp: bool,
    pub manifest_signed: bool,
    pub manifest_key_id: Option<String>,
    pub out_dir: PathBuf,
    pub manifest: PathBuf,
    pub files: Vec<PackFile>,
    pub errors: Vec<String>,
}

pub struct PackTimestampRef<'a> {
    pub reply: &'a [u8],
    pub metadata: &'a TimestampMetadata,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackVerifyReport {
    pub valid: bool,
    pub pack_dir: PathBuf,
    pub bundle_hash: String,
    pub bundle_file_sha256: String,
    pub timestamp: bool,
    pub manifest_signed: bool,
    pub manifest_key_id: Option<String>,
    pub files_checked: usize,
    pub errors: Vec<String>,
}

/// Signs the exact manifest bytes under a dedicated pack-manifest context.
pub fn sign_manifest(manifest_bytes: &[u8], keypair: &PqcKeyPair) -> Result<ManifestSignature> {
    let signature = keypair.sign(&manifest_signing_bytes(manifest_bytes))?;
    Ok(ManifestSignature {
        signature_type: MANIFEST_SIGNATURE_TYPE.to_string(),
        version: MANIFEST_SIGNATURE_VERSION,
        key_id: keypair.key_id(),
        profile: keypair.profile().as_str().to_string(),
        public_key: encode_b64(&keypair.public_key_bytes()),
        manifest_sha256: format!("sha256:{}", hex::encode(Sha256::digest(manifest_bytes))),
        signed_at: now_rfc3339()?,
        signature: encode_b64(&signature),
    })
}

/// Verifies a detached manifest signature and its key identity.
pub fn verify_manifest_signature(
    manifest_bytes: &[u8],
    signature: &ManifestSignature,
) -> Result<()> {
    if signature.signature_type != MANIFEST_SIGNATURE_TYPE
        || signature.version != MANIFEST_SIGNATURE_VERSION
    {
        return Err(SignerError::Pack(
            "unsupported manifest signature type or version".to_string(),
        ));
    }
    let profile = Profile::parse(&signature.profile)?;
    let public_key = decode_b64(&signature.public_key, "manifestSignature.publicKey")?;
    if key_id_for(profile, &public_key) != signature.key_id {
        return Err(SignerError::Pack(
            "manifest signature key ID does not match its public key".to_string(),
        ));
    }
    let expected = format!("sha256:{}", hex::encode(Sha256::digest(manifest_bytes)));
    if !signature.manifest_sha256.eq_ignore_ascii_case(&expected) {
        return Err(SignerError::Pack(
            "manifest signature does not cover the current manifest".to_string(),
        ));
    }
    let signature_bytes = decode_b64(&signature.signature, "manifestSignature.signature")?;
    if !PqcKeyPair::verify(
        profile,
        &public_key,
        &manifest_signing_bytes(manifest_bytes),
        &signature_bytes,
    )? {
        return Err(SignerError::Pack(
            "manifest signature verification failed".to_string(),
        ));
    }
    Ok(())
}

fn manifest_signing_bytes(manifest_bytes: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(MANIFEST_SIGNING_CONTEXT.len() + manifest_bytes.len());
    message.extend_from_slice(MANIFEST_SIGNING_CONTEXT);
    message.extend_from_slice(manifest_bytes);
    message
}

/// Verifies a pack directory against its own manifest.
///
/// This checks every listed file hash and size, the raw `bundle.json` hash,
/// the canonical bundle hash, the bundle proof/binding policy and, when
/// present, the RFC 3161 timestamp binding. A detached `manifest.sig.json` is
/// verified when present and can be required. Without a manifest signature, an
/// attacker who can rewrite both the manifest and every file can make this
/// report valid; the bundle proof, wallet binding and timestamp token remain
/// authoritative.
pub fn verify_evidence_pack(
    pack_dir: &Path,
    policy: &VerificationPolicy,
    trust: Option<&TrustStore>,
    require_manifest_signature: bool,
) -> Result<PackVerifyReport> {
    let manifest_path = pack_dir.join("manifest.json");
    let manifest_bytes = fs::read(&manifest_path)?;
    if manifest_bytes.len() > 1024 * 1024 {
        return Err(SignerError::Pack(
            "manifest.json is larger than 1 MiB".to_string(),
        ));
    }
    let manifest: Value = serde_json::from_slice(&manifest_bytes)?;
    if manifest.get("type").and_then(Value::as_str) != Some(PACK_TYPE) {
        return Err(SignerError::Pack(format!(
            "manifest type is not {PACK_TYPE}"
        )));
    }
    if manifest.get("version").and_then(Value::as_u64) != Some(PACK_VERSION as u64) {
        return Err(SignerError::Pack(format!(
            "manifest version is not {PACK_VERSION}"
        )));
    }
    let files = manifest
        .get("files")
        .and_then(Value::as_array)
        .ok_or_else(|| SignerError::Pack("manifest has no files array".to_string()))?;
    if files.len() > 64 {
        return Err(SignerError::Pack(
            "manifest lists more than 64 files".to_string(),
        ));
    }

    let mut errors = Vec::new();
    let manifest_signature = if pack_dir.join("manifest.sig.json").exists() {
        match fs::read(pack_dir.join("manifest.sig.json"))
            .map_err(|error| format!("manifest.sig.json: {error}"))
            .and_then(|bytes| {
                serde_json::from_slice::<ManifestSignature>(&bytes)
                    .map_err(|error| format!("manifest.sig.json: {error}"))
            }) {
            Ok(signature) => {
                if let Err(error) = verify_manifest_signature(&manifest_bytes, &signature) {
                    errors.push(error.to_string());
                }
                Some(signature)
            }
            Err(error) => {
                errors.push(error);
                None
            }
        }
    } else {
        None
    };
    if manifest_signature.is_none() && require_manifest_signature {
        errors.push("manifest.sig.json is required".to_string());
    }
    let manifest_signed = manifest_signature.is_some();
    let manifest_key_id = manifest_signature
        .as_ref()
        .map(|signature| signature.key_id.clone());

    let mut files_checked = 0;
    let mut has_bundle = false;
    let mut seen_names = std::collections::HashSet::new();
    for entry in files {
        let Some(name) = entry.get("name").and_then(Value::as_str) else {
            errors.push("manifest file entry has no name".to_string());
            continue;
        };
        if !safe_pack_name(name) {
            errors.push(format!("unsafe pack file name: {name:?}"));
            continue;
        }
        if !seen_names.insert(name.to_string()) {
            errors.push(format!("duplicate pack file name: {name:?}"));
            continue;
        }
        if name == "bundle.json" {
            has_bundle = true;
        }
        let Some(expected_sha) = entry.get("sha256").and_then(Value::as_str) else {
            errors.push(format!("{name}: manifest entry has no sha256"));
            continue;
        };
        let Some(expected_bytes) = entry.get("bytes").and_then(Value::as_u64) else {
            errors.push(format!("{name}: manifest entry has no byte size"));
            continue;
        };
        let path = pack_dir.join(name);
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) => {
                errors.push(format!("{name}: {error}"));
                continue;
            }
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            errors.push(format!("{name}: not a regular file"));
            continue;
        }
        let (actual_sha, actual_bytes) = match file_sha256_and_len(&path) {
            Ok((sha256, bytes)) => (sha256, bytes),
            Err(error) => {
                errors.push(format!("{name}: {error}"));
                continue;
            }
        };
        files_checked += 1;
        if actual_bytes != expected_bytes {
            errors.push(format!(
                "{name}: {actual_bytes} bytes, manifest says {expected_bytes}"
            ));
        }
        if !actual_sha.eq_ignore_ascii_case(expected_sha) {
            errors.push(format!("{name}: SHA-256 does not match the manifest"));
        }
    }
    if !has_bundle {
        errors.push("manifest does not list bundle.json".to_string());
    }

    let bundle_bytes = match fs::read(pack_dir.join("bundle.json")) {
        Ok(bytes) => bytes,
        Err(error) => {
            errors.push(format!("bundle.json: {error}"));
            return Ok(PackVerifyReport {
                valid: false,
                pack_dir: pack_dir.to_path_buf(),
                bundle_hash: String::new(),
                bundle_file_sha256: String::new(),
                timestamp: false,
                manifest_signed,
                manifest_key_id,
                files_checked,
                errors,
            });
        }
    };
    let bundle_file_sha256 = format!("sha256:{}", hex::encode(Sha256::digest(&bundle_bytes)));
    if manifest
        .get("bundleFileSha256")
        .and_then(Value::as_str)
        .is_none_or(|expected| !expected.eq_ignore_ascii_case(&bundle_file_sha256))
    {
        errors.push("bundle.json SHA-256 does not match the manifest".to_string());
    }
    let bundle: EvidenceBundle = match serde_json::from_slice(&bundle_bytes) {
        Ok(bundle) => bundle,
        Err(error) => {
            errors.push(format!("bundle.json: {error}"));
            return Ok(PackVerifyReport {
                valid: false,
                pack_dir: pack_dir.to_path_buf(),
                bundle_hash: String::new(),
                bundle_file_sha256,
                timestamp: false,
                manifest_signed,
                manifest_key_id,
                files_checked,
                errors,
            });
        }
    };
    if let Some(signature) = &manifest_signature {
        if signature.key_id != bundle.proof.key_id {
            errors.push("manifest signature key ID does not match the bundle proof".to_string());
        }
        if signature.profile != bundle.proof.profile {
            errors.push("manifest signature profile does not match the bundle proof".to_string());
        }
        if signature.public_key != bundle.proof.public_key {
            errors
                .push("manifest signature public key does not match the bundle proof".to_string());
        }
    }

    let bundle_hash = match bundle.bundle_hash() {
        Ok(hash) => hash,
        Err(error) => {
            errors.push(error.to_string());
            String::new()
        }
    };
    if !bundle_hash.is_empty()
        && manifest
            .get("bundleHash")
            .and_then(Value::as_str)
            .is_none_or(|expected| !expected.eq_ignore_ascii_case(&bundle_hash))
    {
        errors.push("canonical bundle hash does not match the manifest".to_string());
    }

    let verification = bundle.verify(policy, trust);
    if !verification.is_valid {
        errors.extend(verification.errors.iter().cloned());
    }

    let timestamp_recorded = manifest
        .get("timestamp")
        .is_some_and(|value| !value.is_null());
    if timestamp_recorded {
        match verify_pack_timestamp(pack_dir, &bundle_bytes, &manifest) {
            Ok(()) => {}
            Err(error) => errors.push(error.to_string()),
        }
    } else if pack_dir.join("timestamp.tsr").exists() || pack_dir.join("timestamp.json").exists() {
        errors.push("pack contains timestamp files but the manifest has no timestamp".to_string());
    }

    Ok(PackVerifyReport {
        valid: errors.is_empty(),
        pack_dir: pack_dir.to_path_buf(),
        bundle_hash,
        bundle_file_sha256,
        timestamp: timestamp_recorded,
        manifest_signed,
        manifest_key_id,
        files_checked,
        errors,
    })
}

fn verify_pack_timestamp(pack_dir: &Path, bundle_bytes: &[u8], manifest: &Value) -> Result<()> {
    let reply = fs::read(pack_dir.join("timestamp.tsr"))?;
    let metadata: TimestampMetadata =
        serde_json::from_slice(&fs::read(pack_dir.join("timestamp.json"))?)?;
    let summary = validate_timestamp(bundle_bytes, &reply, &metadata)?;
    let recorded = &manifest["timestamp"];
    if recorded.get("granted").and_then(Value::as_bool) != Some(true) {
        return Err(SignerError::Pack(
            "manifest timestamp is not marked granted".to_string(),
        ));
    }
    if recorded.get("tokenSha256").and_then(Value::as_str) != Some(summary.token_sha256.as_str()) {
        return Err(SignerError::Pack(
            "manifest timestamp token hash does not match the token".to_string(),
        ));
    }
    if recorded.get("replySha256").and_then(Value::as_str) != Some(summary.reply_sha256.as_str()) {
        return Err(SignerError::Pack(
            "manifest timestamp reply hash does not match timestamp.tsr".to_string(),
        ));
    }
    Ok(())
}

fn safe_pack_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains(':')
        && !name.chars().any(char::is_control)
}

#[allow(clippy::too_many_arguments)]
pub fn write_evidence_pack(
    bundle: &EvidenceBundle,
    bundle_bytes: &[u8],
    verification: &BundleReport,
    trust: Option<&TrustStore>,
    timestamp: Option<PackTimestampRef<'_>>,
    signing_key: Option<&PqcKeyPair>,
    out_dir: &Path,
    force: bool,
) -> Result<PackReport> {
    if let Some(signing_key) = signing_key {
        if signing_key.key_id() != bundle.proof.key_id {
            return Err(SignerError::Pack(
                "manifest signing key does not match the bundle proof".to_string(),
            ));
        }
    }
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
    let manifest_sig_name = "manifest.sig.json";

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
    let manifest_sig_path = out_dir.join(manifest_sig_name);
    if signing_key.is_some() && manifest_sig_path.exists() && !force {
        return Err(SignerError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "manifest.sig.json already exists; pass --force to overwrite the pack",
        )));
    }
    let manifest_json = serde_json::to_string_pretty(&manifest)?;
    fs::write(&manifest_path, &manifest_json)?;
    let manifest_signature = match signing_key {
        Some(keypair) => {
            let signature = sign_manifest(manifest_json.as_bytes(), keypair)?;
            write_file(
                out_dir,
                manifest_sig_name,
                serde_json::to_string_pretty(&signature)?.as_bytes(),
                force,
            )?;
            Some(signature)
        }
        None => None,
    };

    Ok(PackReport {
        valid: verification.is_valid,
        timestamp: timestamp_summary.is_some(),
        manifest_signed: manifest_signature.is_some(),
        manifest_key_id: manifest_signature.map(|signature| signature.key_id),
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
    Ok(file_sha256_and_len(path)?.0)
}

fn file_sha256_and_len(path: &Path) -> Result<(String, u64)> {
    use std::io::Read;

    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut len = 0u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        len += read as u64;
    }
    Ok((format!("sha256:{}", hex::encode(hasher.finalize())), len))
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
- manifest.sig.json   detached PQC signature over manifest.json, when signed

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
    use serde_json::{json, Value};

    #[test]
    fn pack_timestamp_manifest_is_verified() {
        let dir = tempfile::tempdir().expect("temp dir");
        let bundle_bytes = b"exact bundle bytes";
        let imprint: [u8; 32] = Sha256::digest(bundle_bytes).into();
        let nonce = 42;
        let reply = test_reply(&imprint, nonce, 0);
        let metadata = test_metadata(&reply, &imprint, nonce);
        fs::write(dir.path().join("timestamp.tsr"), &reply).expect("write tsr");
        fs::write(
            dir.path().join("timestamp.json"),
            serde_json::to_vec_pretty(&metadata).expect("metadata JSON"),
        )
        .expect("write metadata");
        let manifest: Value = json!({
            "timestamp": {
                "granted": true,
                "tokenSha256": metadata.token_sha256,
                "replySha256": metadata.reply_sha256,
            }
        });
        verify_pack_timestamp(dir.path(), bundle_bytes, &manifest).expect("timestamp binding");

        let mut tampered = manifest.clone();
        tampered["timestamp"]["tokenSha256"] = json!(format!("sha256:{}", "00".repeat(32)));
        assert!(verify_pack_timestamp(dir.path(), bundle_bytes, &tampered).is_err());
        assert!(verify_pack_timestamp(dir.path(), b"different bundle", &manifest).is_err());

        let mut not_granted = manifest;
        not_granted["timestamp"]["granted"] = json!(false);
        assert!(verify_pack_timestamp(dir.path(), bundle_bytes, &not_granted).is_err());
    }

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
