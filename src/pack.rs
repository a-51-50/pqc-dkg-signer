//! Portable evidence pack.
//!
//! The pack is a directory with the authoritative JSON artifacts, the printable
//! report, an optional trust-store snapshot, and a SHA-256 manifest. It is not a
//! signature over itself; the bundle/proof/binding remain authoritative.

use crate::bundle::{BundleReport, EvidenceBundle};
use crate::error::{Result, SignerError};
use crate::report::render_evidence_report;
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
pub struct PackReport {
    pub valid: bool,
    pub out_dir: PathBuf,
    pub manifest: PathBuf,
    pub files: Vec<PackFile>,
    pub errors: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
pub fn write_evidence_pack(
    bundle: &EvidenceBundle,
    verification: &BundleReport,
    trust: Option<&TrustStore>,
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
    let report_name = "evidence-report.html";
    let readme_name = "README.txt";

    let bundle_json = bundle.to_json_pretty()?;
    let seal_json = serde_json::to_string_pretty(&bundle.seal)?;
    let proof_json = serde_json::to_string_pretty(&bundle.proof)?;
    let report_html = render_evidence_report(bundle, verification, trust)?;
    let readme = pack_readme();
    let trust_json = trust.map(TrustStore::to_json_pretty).transpose()?;

    write_file(out_dir, bundle_name, bundle_json.as_bytes(), force)?;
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
    write_file(out_dir, report_name, report_html.as_bytes(), force)?;
    write_file(out_dir, readme_name, readme.as_bytes(), force)?;

    for name in [
        bundle_name,
        seal_name,
        proof_name,
        binding_name,
        trust_name,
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
        "verification": {
            "valid": verification.is_valid,
            "integrityValid": verification.proof.integrity_valid,
            "authorshipBound": verification.proof.authorship_bound,
            "trusted": verification.proof.trusted,
            "errors": &verification.errors,
        },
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
        out_dir: out_dir.to_path_buf(),
        manifest: manifest_path,
        files,
        errors: verification.errors.clone(),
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

- bundle.json        authoritative evidence bundle (seal, proof, binding, trust snapshot)
- seal.json           DKG finalize seal committed by the proof
- proof.json          detached ML-DSA/SLH-DSA seal attestation
- key-binding.json    wallet-signed PQC key binding, when embedded
- trust-store.json    trust-store snapshot, when supplied
- evidence-report.html printable human-readable report
- manifest.json       SHA-256 hashes of every file above

Verify the bundle with:

  pqc-dkg-signer bundle-verify --bundle bundle.json --trust trust-store.json

Verify against DKG-stored metadata with:

  pqc-dkg-signer bundle-verify-online --bundle bundle.json --context-graph <cg> --proxy <proxy>

The manifest is an integrity aid, not a signature. The DKG seal, the PQC proof
and the wallet binding are the authoritative cryptographic artifacts.
"#
    .to_string()
}
