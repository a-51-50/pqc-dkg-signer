use pqc_dkg_signer::{
    key_id_for, sign_seal, verify_attestation, DkgSeal, EvidenceBundle, KeyFile, PqcKeyPair,
    Profile, SignOptions, TrustSnapshot, TrustStore, TrustedKey, VerificationPolicy,
};
use std::path::PathBuf;

fn seal() -> DkgSeal {
    DkgSeal {
        context_graph_id: "cg:evidence".to_string(),
        ka_name: Some("pack-001".to_string()),
        merkle_root: format!("0x{}", "11".repeat(32)),
        eip712_digest: format!("0x{}", "22".repeat(32)),
        author_address: format!("0x{}", "aa".repeat(20)),
        reserved_ka_id: "123456789".to_string(),
        scheme_version: 1,
        chain_id: 8453,
        kav10_address: format!("0x{}", "bb".repeat(20)),
    }
}

fn options() -> SignOptions {
    SignOptions {
        created: Some("2026-01-01T00:00:00Z".to_string()),
        expires: Some("2035-01-01T00:00:00Z".to_string()),
        nonce: Some("00112233445566778899aabbccddeeff".to_string()),
        domain: None,
    }
}

fn trust_for(keypair: &PqcKeyPair, author: &str) -> TrustStore {
    TrustStore {
        version: 1,
        keys: vec![TrustedKey {
            author_address: author.to_string(),
            key_id: keypair.key_id(),
            profile: keypair.profile().as_str().to_string(),
            public_key: pqc_dkg_signer::types::encode_b64(&keypair.public_key_bytes()),
            valid_from: Some("2020-01-01T00:00:00Z".to_string()),
            valid_until: Some("2035-01-01T00:00:00Z".to_string()),
            revoked: false,
            label: Some("test key".to_string()),
        }],
    }
}

#[test]
fn sign_and_verify_ml_dsa_65() {
    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let seal = seal();
    let attestation = sign_seal(&seal, &keypair, &options()).unwrap();
    let trust = trust_for(&keypair, &seal.author_address);
    let report = verify_attestation(
        &attestation,
        &seal,
        &VerificationPolicy::default(),
        Some(&trust),
    );
    assert!(report.is_valid, "{:?}", report);
    assert!(report.integrity_valid);
    assert!(report.authorship_bound);
    assert_eq!(report.key_id, keypair.key_id());
}

#[test]
fn tampered_merkle_root_fails() {
    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let seal = seal();
    let mut attestation = sign_seal(&seal, &keypair, &options()).unwrap();
    attestation.merkle_root = format!("0x{}", "33".repeat(32));
    let trust = trust_for(&keypair, &seal.author_address);
    let report = verify_attestation(
        &attestation,
        &seal,
        &VerificationPolicy::default(),
        Some(&trust),
    );
    assert!(!report.is_valid);
    assert!(!report.integrity_valid);
}

#[test]
fn tampered_eip712_digest_fails() {
    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let seal = seal();
    let mut attestation = sign_seal(&seal, &keypair, &options()).unwrap();
    attestation.eip712_digest = format!("0x{}", "44".repeat(32));
    let trust = trust_for(&keypair, &seal.author_address);
    let report = verify_attestation(
        &attestation,
        &seal,
        &VerificationPolicy::default(),
        Some(&trust),
    );
    assert!(!report.is_valid);
}

#[test]
fn tampered_metadata_breaks_signature() {
    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let seal = seal();
    let mut attestation = sign_seal(&seal, &keypair, &options()).unwrap();
    attestation.created = "2026-02-01T00:00:00Z".to_string();
    let trust = trust_for(&keypair, &seal.author_address);
    let report = verify_attestation(
        &attestation,
        &seal,
        &VerificationPolicy::default(),
        Some(&trust),
    );
    assert!(!report.is_valid);
    assert!(report
        .errors
        .iter()
        .any(|error| error.contains("signature")));
}

#[test]
fn profile_tamper_fails() {
    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let seal = seal();
    let mut attestation = sign_seal(&seal, &keypair, &options()).unwrap();
    attestation.profile = "slh-dsa-128s".to_string();
    let trust = trust_for(&keypair, &seal.author_address);
    let report = verify_attestation(
        &attestation,
        &seal,
        &VerificationPolicy::default(),
        Some(&trust),
    );
    assert!(!report.is_valid);
}

#[test]
fn key_substitution_fails() {
    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let other = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let seal = seal();
    let mut attestation = sign_seal(&seal, &keypair, &options()).unwrap();
    attestation.public_key = pqc_dkg_signer::types::encode_b64(&other.public_key_bytes());
    let trust = trust_for(&keypair, &seal.author_address);
    let report = verify_attestation(
        &attestation,
        &seal,
        &VerificationPolicy::default(),
        Some(&trust),
    );
    assert!(!report.is_valid);
}

#[test]
fn wrong_author_with_policy_fails() {
    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let seal = seal();
    let attestation = sign_seal(&seal, &keypair, &options()).unwrap();
    let trust = trust_for(&keypair, &seal.author_address);
    let policy = VerificationPolicy {
        expected_author: Some(format!("0x{}", "cc".repeat(20))),
        ..VerificationPolicy::default()
    };
    let report = verify_attestation(&attestation, &seal, &policy, Some(&trust));
    assert!(!report.is_valid);
}

#[test]
fn expired_attestation_fails() {
    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let seal = seal();
    let expired_options = SignOptions {
        created: Some("2020-01-01T00:00:00Z".to_string()),
        expires: Some("2021-01-01T00:00:00Z".to_string()),
        nonce: Some("00112233445566778899aabbccddeeff".to_string()),
        domain: None,
    };
    let attestation = sign_seal(&seal, &keypair, &expired_options).unwrap();
    let trust = trust_for(&keypair, &seal.author_address);
    let report = verify_attestation(
        &attestation,
        &seal,
        &VerificationPolicy::default(),
        Some(&trust),
    );
    assert!(!report.is_valid);
    assert!(report.errors.iter().any(|error| error.contains("expired")));
}

#[test]
fn revoked_key_fails() {
    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let seal = seal();
    let attestation = sign_seal(&seal, &keypair, &options()).unwrap();
    let mut trust = trust_for(&keypair, &seal.author_address);
    trust.keys[0].revoked = true;
    let report = verify_attestation(
        &attestation,
        &seal,
        &VerificationPolicy::default(),
        Some(&trust),
    );
    assert!(!report.is_valid);
}

#[test]
fn missing_trust_store_fails_closed() {
    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let seal = seal();
    let attestation = sign_seal(&seal, &keypair, &options()).unwrap();
    let report = verify_attestation(&attestation, &seal, &VerificationPolicy::default(), None);
    assert!(!report.is_valid);
}

#[test]
fn explicit_integrity_only_mode_can_skip_binding() {
    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let seal = seal();
    let attestation = sign_seal(&seal, &keypair, &options()).unwrap();
    let policy = VerificationPolicy {
        require_key_binding: false,
        ..VerificationPolicy::default()
    };
    let report = verify_attestation(&attestation, &seal, &policy, None);
    assert!(report.is_valid, "{:?}", report);
}

#[test]
fn key_file_roundtrip_and_wrong_passphrase() {
    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key.bin");
    KeyFile::save(&path, &keypair, "correct horse battery staple").unwrap();
    let (profile, public_key) = KeyFile::read_public(&path).unwrap();
    assert_eq!(profile, Profile::MlDsa65);
    assert_eq!(public_key, keypair.public_key_bytes());
    let loaded = KeyFile::load(&path, "correct horse battery staple").unwrap();
    assert_eq!(loaded.key_id(), keypair.key_id());
    let wrong = KeyFile::load(&path, "wrong passphrase");
    assert!(wrong.is_err());
}

#[test]
fn key_file_tamper_fails() {
    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key.bin");
    KeyFile::save(&path, &keypair, "passphrase").unwrap();
    let mut bytes = std::fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    std::fs::write(&path, bytes).unwrap();
    assert!(KeyFile::load(&path, "passphrase").is_err());
}

#[test]
fn canonical_bytes_change_when_metadata_changes() {
    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let seal = seal();
    let attestation = sign_seal(&seal, &keypair, &options()).unwrap();
    let first = attestation.canonical_signing_bytes().unwrap();
    let mut changed = attestation.clone();
    changed.ka_name = Some("pack-002".to_string());
    let second = changed.canonical_signing_bytes().unwrap();
    assert_ne!(first, second);
}

#[test]
fn key_id_matches_public_key() {
    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let public_key = keypair.public_key_bytes();
    assert_eq!(key_id_for(Profile::MlDsa65, &public_key), keypair.key_id());
}

#[test]
fn trust_store_rejects_invalid_public_key_length() {
    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let json = serde_json::json!({
        "version": 1,
        "keys": [{
            "authorAddress": format!("0x{}", "aa".repeat(20)),
            "keyId": keypair.key_id(),
            "profile": "ml-dsa-65",
            "publicKey": pqc_dkg_signer::types::encode_b64(&[0u8; 4]),
            "revoked": false
        }]
    })
    .to_string();
    assert!(TrustStore::from_json_str(&json).is_err());
}

#[test]
fn rejects_expires_before_created() {
    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let seal = seal();
    let bad = SignOptions {
        created: Some("2026-01-01T00:00:00Z".to_string()),
        expires: Some("2025-01-01T00:00:00Z".to_string()),
        nonce: Some("00112233445566778899aabbccddeeff".to_string()),
        domain: None,
    };
    assert!(sign_seal(&seal, &keypair, &bad).is_err());
}

#[test]
fn rejects_bad_seal_fields() {
    let mut bad = seal();
    bad.merkle_root = "not-hex".to_string();
    assert!(bad.normalize().is_err());

    let mut bad = seal();
    bad.author_address = "0x1234".to_string();
    assert!(bad.normalize().is_err());

    let mut bad = seal();
    bad.reserved_ka_id = "00123".to_string();
    let normalized = bad.normalize().unwrap();
    assert_eq!(normalized.reserved_ka_id, "123");
}

#[test]
fn generated_proof_has_expected_size_bounds() {
    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let attestation = sign_seal(&seal(), &keypair, &options()).unwrap();
    let json = attestation.to_json_pretty().unwrap();
    // ML-DSA-65 public key + signature + metadata is roughly 8-10 KB in JSON.
    assert!(json.len() > 7_000);
    assert!(json.len() < 20_000);
}

#[cfg(feature = "slh-dsa-128s")]
#[test]
fn sign_and_verify_slh_dsa_128s() {
    let keypair = PqcKeyPair::generate(Profile::SlhDsa128s).unwrap();
    let seal = seal();
    let attestation = sign_seal(&seal, &keypair, &options()).unwrap();
    let trust = trust_for(&keypair, &seal.author_address);
    let report = verify_attestation(
        &attestation,
        &seal,
        &VerificationPolicy::default(),
        Some(&trust),
    );
    assert!(report.is_valid, "{:?}", report);
}

#[test]
fn key_file_path_is_reported_by_key_id_helper() {
    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path: PathBuf = dir.path().join("key.bin");
    KeyFile::save(&path, &keypair, "passphrase").unwrap();
    let (profile, public_key) = KeyFile::read_public(&path).unwrap();
    assert_eq!(key_id_for(profile, &public_key), keypair.key_id());
}

#[test]
fn trust_store_upsert_and_revoke() {
    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let seal = seal();
    let mut trust = trust_for(&keypair, &seal.author_address);
    let original = trust.keys[0].clone();

    let mut second = original.clone();
    let second_keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    second.key_id = second_keypair.key_id();
    second.public_key = pqc_dkg_signer::types::encode_b64(&second_keypair.public_key_bytes());
    trust.upsert(second).unwrap();
    assert_eq!(trust.keys.len(), 2);

    trust
        .revoke(&seal.author_address, &keypair.key_id())
        .unwrap();
    assert!(
        trust
            .find(&seal.author_address, &keypair.key_id())
            .unwrap()
            .revoked
    );
    assert!(trust
        .revoke(&seal.author_address, "sha256:missing")
        .is_err());
}

#[test]
fn evidence_bundle_roundtrip_and_tamper() {
    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let seal = seal();
    let proof = sign_seal(&seal, &keypair, &options()).unwrap();
    let trust = trust_for(&keypair, &seal.author_address);
    let trusted_key = trust
        .find(&seal.author_address, &keypair.key_id())
        .unwrap()
        .clone();
    let snapshot =
        TrustSnapshot::from_trusted_key(&trusted_key, Some(trust.canonical_hash().unwrap()))
            .unwrap();
    let bundle = EvidenceBundle::new(
        seal.clone(),
        proof,
        Some("did:dkg:test/1".to_string()),
        Some(snapshot),
        Some("evidence test".to_string()),
    )
    .unwrap();
    let report = bundle.verify(&VerificationPolicy::default(), Some(&trust));
    assert!(report.is_valid, "{:?}", report);
    assert!(report.errors.is_empty());

    let mut tampered = bundle.clone();
    tampered.data.merkle_root = format!("0x{}", "33".repeat(32));
    let report = tampered.verify(&VerificationPolicy::default(), Some(&trust));
    assert!(!report.is_valid);

    let mut tampered = bundle.clone();
    tampered.trust.as_mut().unwrap().public_key_sha256 = format!("sha256:{}", "44".repeat(32));
    let report = tampered.verify(&VerificationPolicy::default(), Some(&trust));
    assert!(!report.is_valid);

    let mut tampered = bundle;
    tampered.proof.signature = "AAAA".to_string();
    let report = tampered.verify(&VerificationPolicy::default(), Some(&trust));
    assert!(!report.is_valid);
}
