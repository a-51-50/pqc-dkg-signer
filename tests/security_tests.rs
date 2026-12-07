use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use pqc_dkg_signer::{
    key_id_for, publish_bundle, render_evidence_report, sign_seal, verify_attestation,
    verify_evidence_pack, write_evidence_pack, CompanionPlan, DkgSeal, EvidenceBundle, KeyFile,
    PqcKeyBinding, PqcKeyPair, PqcKeyRevocation, Profile, PublishConfig, SignOptions,
    TrustSnapshot, TrustStore, TrustedKey, VerificationPolicy,
};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use zeroize::Zeroizing;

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
            binding_sha256: None,
            binding_eip712_digest: None,
            chain_id: None,
            revoked_at: None,
            revocation_sha256: None,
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
fn key_rekey_preserves_key_id_and_rotates_passphrase() {
    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("old.bin");
    let out = dir.path().join("new.bin");
    KeyFile::save(&source, &keypair, "old passphrase").unwrap();
    let source_bytes = std::fs::read(&source).unwrap();

    let rekeyed = KeyFile::rekey(&source, &out, "old passphrase", "new passphrase").unwrap();
    assert_eq!(rekeyed.key_id(), keypair.key_id());
    assert_eq!(std::fs::read(&source).unwrap(), source_bytes);
    assert!(KeyFile::load(&out, "old passphrase").is_err());
    let loaded = KeyFile::load(&out, "new passphrase").unwrap();
    assert_eq!(loaded.key_id(), keypair.key_id());
    assert_ne!(std::fs::read(&out).unwrap(), source_bytes);

    assert!(KeyFile::rekey(&source, &source, "old passphrase", "new passphrase").is_err());
    let alias = dir.path().join(".").join("old.bin");
    assert!(KeyFile::rekey(&source, &alias, "old passphrase", "new passphrase").is_err());
    assert!(KeyFile::rekey(
        &source,
        &dir.path().join("same.bin"),
        "old passphrase",
        "old passphrase"
    )
    .is_err());
    assert!(KeyFile::rekey(
        &source,
        &dir.path().join("wrong.bin"),
        "wrong passphrase",
        "new passphrase"
    )
    .is_err());
}

#[cfg(windows)]
#[test]
fn dpapi_key_roundtrip_sign_and_export() {
    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("key.bin");
    let dpapi = dir.path().join("key.dpapi");
    let exported = dir.path().join("key-exported.bin");
    KeyFile::save(&source, &keypair, "passphrase").unwrap();
    assert!(KeyFile::requires_passphrase(&source).unwrap());

    KeyFile::protect_dpapi(&source, &dpapi, "passphrase").unwrap();
    assert!(KeyFile::is_dpapi(&dpapi).unwrap());
    assert!(!KeyFile::requires_passphrase(&dpapi).unwrap());
    let (profile, public_key) = KeyFile::read_public(&dpapi).unwrap();
    assert_eq!(profile, Profile::MlDsa65);
    assert_eq!(public_key, keypair.public_key_bytes());

    let loaded = KeyFile::load(&dpapi, "").unwrap();
    assert_eq!(loaded.key_id(), keypair.key_id());
    let message = b"dpapi signing test";
    let signature = loaded.sign(message).unwrap();
    assert!(PqcKeyPair::verify(
        Profile::MlDsa65,
        &keypair.public_key_bytes(),
        message,
        &signature
    )
    .unwrap());

    let mut tampered = std::fs::read(&dpapi).unwrap();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    let tampered_path = dir.path().join("tampered.dpapi");
    std::fs::write(&tampered_path, tampered).unwrap();
    assert!(KeyFile::load(&tampered_path, "").is_err());

    KeyFile::unprotect_dpapi(&dpapi, &exported, "new passphrase").unwrap();
    assert_eq!(
        KeyFile::load(&exported, "new passphrase").unwrap().key_id(),
        keypair.key_id()
    );
    assert!(KeyFile::load(&exported, "passphrase").is_err());
}

#[cfg(not(windows))]
#[test]
fn dpapi_is_rejected_off_windows() {
    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("key.bin");
    KeyFile::save(&source, &keypair, "passphrase").unwrap();
    assert!(KeyFile::protect_dpapi(&source, &dir.path().join("key.dpapi"), "passphrase").is_err());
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

fn evidence_bundle() -> (EvidenceBundle, TrustStore) {
    let (bundle, trust, _keypair) = evidence_bundle_with_key();
    (bundle, trust)
}

fn evidence_bundle_with_key() -> (EvidenceBundle, TrustStore, PqcKeyPair) {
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
        seal,
        proof,
        Some("did:dkg:test/1".to_string()),
        Some(snapshot),
        None,
    )
    .unwrap();
    (bundle, trust, keypair)
}

#[test]
fn companion_plan_builds_dkg_quads() {
    let (bundle, _trust) = evidence_bundle();
    let plan = CompanionPlan::new(
        &bundle,
        "cg:evidence",
        Some("pqc-evidence-test".to_string()),
    )
    .unwrap();
    assert_eq!(plan.ka_name, "pqc-evidence-test");
    assert!(plan.subject.starts_with("urn:dkg:pqc:evidence:"));
    assert!(plan.quads.len() >= 6);
    assert!(plan.quads.iter().all(|quad| quad.subject == plan.subject));
    let bundle_quad = plan
        .quads
        .iter()
        .find(|quad| quad.predicate.ends_with("pqcEvidenceBundle"))
        .unwrap();
    assert!(bundle_quad.object.starts_with('"'));
    assert!(bundle_quad.object.ends_with('"'));
    assert!(bundle_quad.object.contains("\\\"type\\\""));
}

#[tokio::test]
async fn companion_publish_calls_dkg_lifecycle_through_proxy() {
    let (bundle, _trust) = evidence_bundle();
    let plan = CompanionPlan::new(
        &bundle,
        "cg:evidence",
        Some("pqc-evidence-test".to_string()),
    )
    .unwrap();
    let state = MockDkg::default();
    let app = Router::new()
        .route("/api/knowledge-assets", post(mock_create))
        .route("/api/knowledge-assets/{name}/wm/write", post(mock_write))
        .route(
            "/api/knowledge-assets/{name}/wm/finalize",
            post(mock_finalize),
        )
        .route("/api/knowledge-assets/{name}/swm/share", post(mock_share))
        .route(
            "/api/knowledge-assets/{name}/vm/publish",
            post(mock_publish),
        )
        .with_state(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let config = PublishConfig {
        base_url: url::Url::parse(&format!("http://{addr}")).unwrap(),
        proxy_token: Some(Zeroizing::new("client-token".to_string())),
        timeout: Duration::from_secs(5),
        stage_only: false,
        publish_async: false,
        poll_interval: Duration::from_millis(10),
        wait_timeout: Duration::from_secs(2),
    };
    let report = publish_bundle(&plan, &config).await.unwrap();
    assert_eq!(report.ka_name, "pqc-evidence-test");
    assert_eq!(report.publish["jobId"], "job-1");

    let calls = state.calls.lock().unwrap().clone();
    assert_eq!(calls.len(), 5);
    assert_eq!(calls[0].route, "create");
    assert_eq!(calls[1].route, "write:pqc-evidence-test");
    assert_eq!(calls[2].route, "finalize:pqc-evidence-test");
    assert_eq!(calls[3].route, "share:pqc-evidence-test");
    assert_eq!(calls[4].route, "publish:pqc-evidence-test");
    assert_eq!(calls[0].body["finalize"], false);
    assert_eq!(
        calls[2].body["authorAgentAddress"],
        "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    );
    assert_eq!(
        calls[1].body["quads"].as_array().unwrap().len(),
        plan.quads.len()
    );
    assert!(calls
        .iter()
        .all(|call| call.proxy_token.as_deref() == Some("client-token")));

    server.abort();
}

#[tokio::test]
async fn companion_publish_async_polls_publisher_job() {
    let (bundle, _trust) = evidence_bundle();
    let plan = CompanionPlan::new(
        &bundle,
        "cg:evidence",
        Some("pqc-evidence-async".to_string()),
    )
    .unwrap();
    let state = MockDkg::default();
    let app = Router::new()
        .route("/api/knowledge-assets", post(mock_create))
        .route("/api/knowledge-assets/{name}/wm/write", post(mock_write))
        .route(
            "/api/knowledge-assets/{name}/wm/finalize",
            post(mock_finalize),
        )
        .route("/api/knowledge-assets/{name}/swm/share", post(mock_share))
        .route(
            "/api/knowledge-assets/{name}/vm/publish-async",
            post(mock_publish_async),
        )
        .route("/api/publisher/job", get(mock_job))
        .with_state(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let config = PublishConfig {
        base_url: url::Url::parse(&format!("http://{addr}")).unwrap(),
        proxy_token: None,
        timeout: Duration::from_secs(5),
        stage_only: false,
        publish_async: true,
        poll_interval: Duration::from_millis(10),
        wait_timeout: Duration::from_secs(2),
    };
    let report = publish_bundle(&plan, &config).await.unwrap();
    assert!(report.publish_async);
    assert_eq!(report.job_id.as_deref(), Some("job-async-1"));
    assert_eq!(report.publish["job"]["status"], "finalized");

    let calls = state.calls.lock().unwrap().clone();
    assert_eq!(calls.len(), 6);
    assert_eq!(calls[4].route, "publish-async:pqc-evidence-async");
    assert_eq!(calls[5].route, "job");
    server.abort();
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

#[derive(Debug, Clone)]
struct MockCall {
    route: String,
    body: Value,
    proxy_token: Option<String>,
}

#[derive(Clone, Default)]
struct MockDkg {
    calls: Arc<Mutex<Vec<MockCall>>>,
}

fn record(state: &MockDkg, route: &str, headers: &HeaderMap, body: Value) {
    state.calls.lock().unwrap().push(MockCall {
        route: route.to_string(),
        body,
        proxy_token: headers
            .get("x-pqc-proxy-token")
            .and_then(|value| value.to_str().ok())
            .map(|value| value.to_string()),
    });
}

async fn mock_create(
    State(state): State<MockDkg>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Json<Value> {
    record(&state, "create", &headers, body);
    Json(json!({"ok": true}))
}

async fn mock_write(
    State(state): State<MockDkg>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Json<Value> {
    record(&state, &format!("write:{name}"), &headers, body.clone());
    Json(json!({"written": body["quads"].as_array().map(Vec::len).unwrap_or(0)}))
}

async fn mock_finalize(
    State(state): State<MockDkg>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Json<Value> {
    record(&state, &format!("finalize:{name}"), &headers, body);
    Json(json!({
        "merkleRoot": format!("0x{}", "11".repeat(32)),
        "eip712Digest": format!("0x{}", "22".repeat(32)),
    }))
}

async fn mock_share(
    State(state): State<MockDkg>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Json<Value> {
    record(&state, &format!("share:{name}"), &headers, body);
    Json(json!({"swmShared": true}))
}

async fn mock_publish(
    State(state): State<MockDkg>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    record(&state, &format!("publish:{name}"), &headers, body);
    (
        StatusCode::ACCEPTED,
        Json(json!({"jobId": "job-1", "status": "queued"})),
    )
}

async fn mock_publish_async(
    State(state): State<MockDkg>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    record(&state, &format!("publish-async:{name}"), &headers, body);
    (
        StatusCode::ACCEPTED,
        Json(json!({"jobId": "job-async-1", "state": "queued"})),
    )
}

async fn mock_job(State(state): State<MockDkg>, headers: HeaderMap) -> Json<Value> {
    record(&state, "job", &headers, json!({}));
    Json(json!({"job": {"status": "finalized", "txHash": "0xasync"}}))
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

const TEST_AUTHOR: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
// Public Anvil/Hardhat test key; never use for real funds.
const TEST_SECP256K1_KEY: &str = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

fn binding_seal() -> DkgSeal {
    let mut seal = seal();
    seal.author_address = TEST_AUTHOR.to_string();
    seal
}

fn wallet_sign(digest: &[u8; 32]) -> String {
    use k256::ecdsa::SigningKey;
    let key = SigningKey::from_slice(&hex::decode(TEST_SECP256K1_KEY).unwrap()).unwrap();
    let (signature, recovery_id) = key.sign_prehash_recoverable(digest);
    let mut bytes = signature.to_bytes().to_vec();
    bytes.push(recovery_id.to_byte());
    format!("0x{}", hex::encode(bytes))
}

fn test_binding(keypair: &PqcKeyPair, seal: &DkgSeal) -> PqcKeyBinding {
    let binding = PqcKeyBinding::new(
        &seal.author_address,
        keypair.profile(),
        &keypair.public_key_bytes(),
        seal.chain_id,
        Some("2020-01-01T00:00:00Z".to_string()),
        Some("2035-01-01T00:00:00Z".to_string()),
        None,
        Some("2026-01-01T00:00:00Z".to_string()),
    )
    .unwrap();
    let signature = wallet_sign(&binding.eip712_digest_bytes().unwrap());
    binding.with_signature(&signature).unwrap()
}

#[tokio::test]
async fn key_binding_plan_publishes_binding_quads() {
    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let seal = binding_seal();
    let binding = test_binding(&keypair, &seal);
    let plan = CompanionPlan::from_quads(
        &seal.context_graph_id,
        "pqc-keybinding-test".to_string(),
        binding.binding_hash().unwrap(),
        binding.subject(),
        binding.author_address.clone(),
        binding.quads().unwrap(),
    )
    .unwrap();
    assert!(plan
        .quads
        .iter()
        .any(|quad| quad.predicate.ends_with("pqcKeyBinding")));

    let state = MockDkg::default();
    let app = Router::new()
        .route("/api/knowledge-assets", post(mock_create))
        .route("/api/knowledge-assets/{name}/wm/write", post(mock_write))
        .route(
            "/api/knowledge-assets/{name}/wm/finalize",
            post(mock_finalize),
        )
        .route("/api/knowledge-assets/{name}/swm/share", post(mock_share))
        .with_state(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let config = PublishConfig {
        base_url: url::Url::parse(&format!("http://{addr}")).unwrap(),
        proxy_token: None,
        timeout: Duration::from_secs(5),
        stage_only: true,
        publish_async: false,
        poll_interval: Duration::from_millis(10),
        wait_timeout: Duration::from_secs(2),
    };
    let report = pqc_dkg_signer::publish_plan(&plan, &config).await.unwrap();
    assert!(report.stage_only);
    let calls = state.calls.lock().unwrap().clone();
    assert_eq!(calls.len(), 4);
    assert!(calls[1].body["quads"]
        .as_array()
        .unwrap()
        .iter()
        .any(|quad| quad["predicate"]
            .as_str()
            .unwrap()
            .ends_with("pqcKeyBinding")));
    server.abort();
}

#[tokio::test]
async fn fetches_binding_and_revocation_from_dkg_query() {
    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let seal = binding_seal();
    let binding = test_binding(&keypair, &seal);
    let mut revocation = PqcKeyRevocation::new(
        TEST_AUTHOR,
        &binding.key_id,
        "2027-01-01T00:00:00Z".to_string(),
        Some("retired".to_string()),
        seal.chain_id,
    )
    .unwrap();
    revocation.signature = wallet_sign(&revocation.eip712_digest_bytes().unwrap());

    let binding_json = serde_json::to_string(&binding).unwrap();
    let revocation_json = serde_json::to_string(&revocation).unwrap();
    let binding_literal = serde_json::to_string(&binding_json).unwrap();
    let revocation_literal = serde_json::to_string(&revocation_json).unwrap();
    let response = move |Json(body): Json<Value>| {
        let sparql = body["sparql"].as_str().unwrap();
        let (predicate, literal) = if sparql.contains("keyrevocation") {
            (
                "http://dkg.io/ontology/pqcKeyRevocation",
                revocation_literal.clone(),
            )
        } else {
            (
                "http://dkg.io/ontology/pqcKeyBinding",
                binding_literal.clone(),
            )
        };
        async move {
            Json(json!({
                "type": "bindings",
                "bindings": [{"p": predicate, "o": literal}]
            }))
        }
    };
    let app = Router::new().route("/api/query", post(response));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let config = pqc_dkg_signer::RemoteConfig {
        base_url: url::Url::parse(&format!("http://{addr}")).unwrap(),
        proxy_token: None,
        dkg_token: None,
        timeout: Duration::from_secs(5),
    };
    let fetched =
        pqc_dkg_signer::fetch_key_binding(&config, &seal.context_graph_id, &binding.key_id)
            .await
            .unwrap();
    assert_eq!(
        fetched.binding_hash().unwrap(),
        binding.binding_hash().unwrap()
    );

    let fetched =
        pqc_dkg_signer::fetch_key_revocation(&config, &seal.context_graph_id, &binding.key_id)
            .await
            .unwrap()
            .unwrap();
    assert_eq!(
        fetched.revocation_hash().unwrap(),
        revocation.revocation_hash().unwrap()
    );
    server.abort();
}

#[tokio::test]
async fn fetch_key_revocation_selects_the_latest() {
    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let seal = binding_seal();
    let binding = test_binding(&keypair, &seal);

    let mut older = PqcKeyRevocation::new(
        TEST_AUTHOR,
        &binding.key_id,
        "2027-01-01T00:00:00Z".to_string(),
        Some("older".to_string()),
        seal.chain_id,
    )
    .unwrap();
    older.signature = wallet_sign(&older.eip712_digest_bytes().unwrap());
    let mut newer = PqcKeyRevocation::new(
        TEST_AUTHOR,
        &binding.key_id,
        "2028-01-01T00:00:00Z".to_string(),
        Some("newer".to_string()),
        seal.chain_id,
    )
    .unwrap();
    newer.signature = wallet_sign(&newer.eip712_digest_bytes().unwrap());

    let older_literal = serde_json::to_string(&serde_json::to_string(&older).unwrap()).unwrap();
    let newer_literal = serde_json::to_string(&serde_json::to_string(&newer).unwrap()).unwrap();
    let app = Router::new().route(
        "/api/query",
        post(move |Json(_body): Json<Value>| {
            let older = older_literal.clone();
            let newer = newer_literal.clone();
            async move {
                Json(json!({"result": {"bindings": [
                    {"p": "http://dkg.io/ontology/pqcKeyRevocation", "o": older},
                    {"p": "http://dkg.io/ontology/pqcKeyRevocation", "o": newer}
                ]}}))
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let config = pqc_dkg_signer::RemoteConfig {
        base_url: url::Url::parse(&format!("http://{addr}")).unwrap(),
        proxy_token: None,
        dkg_token: None,
        timeout: Duration::from_secs(5),
    };
    let fetched =
        pqc_dkg_signer::fetch_key_revocation(&config, &seal.context_graph_id, &binding.key_id)
            .await
            .unwrap()
            .unwrap();
    assert_eq!(fetched.revoked_at, "2028-01-01T00:00:00Z");
    server.abort();
}

#[test]
fn bundle_embeds_and_verifies_wallet_signed_key_binding() {
    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let seal = binding_seal();
    let proof = sign_seal(&seal, &keypair, &options()).unwrap();
    let binding = test_binding(&keypair, &seal);

    let mut trust = trust_for(&keypair, &seal.author_address);
    trust
        .upsert(
            binding
                .to_trusted_key(Some("wallet binding".to_string()))
                .unwrap(),
        )
        .unwrap();
    let trusted_key = trust
        .find(&seal.author_address, &keypair.key_id())
        .unwrap()
        .clone();
    let snapshot =
        TrustSnapshot::from_trusted_key(&trusted_key, Some(trust.canonical_hash().unwrap()))
            .unwrap();
    let bundle = EvidenceBundle::new(seal.clone(), proof, None, Some(snapshot), None)
        .unwrap()
        .with_key_binding(binding)
        .unwrap();

    let report = bundle.verify(&VerificationPolicy::default(), Some(&trust));
    assert!(report.is_valid, "{:?}", report);

    let mut tampered = bundle.clone();
    tampered.key_binding.as_mut().unwrap().valid_until = Some("2036-01-01T00:00:00Z".to_string());
    let report = tampered.verify(&VerificationPolicy::default(), Some(&trust));
    assert!(!report.is_valid);
    assert!(report
        .errors
        .iter()
        .any(|error| error.contains("key binding signature is invalid")));

    let mut tampered = bundle.clone();
    tampered.trust.as_mut().unwrap().binding_sha256 = Some(format!("sha256:{}", "44".repeat(32)));
    let report = tampered.verify(&VerificationPolicy::default(), Some(&trust));
    assert!(!report.is_valid);
    assert!(report
        .errors
        .iter()
        .any(|error| error.contains("key binding hash")));
}

#[test]
fn binding_chain_id_must_match_the_seal() {
    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let seal = binding_seal();
    let proof = sign_seal(&seal, &keypair, &options()).unwrap();
    let mut other_chain_seal = seal.clone();
    other_chain_seal.chain_id = 1;
    let binding = test_binding(&keypair, &other_chain_seal);
    let mut trust = trust_for(&keypair, &seal.author_address);
    trust.keys[0].chain_id = Some(binding.chain_id);

    let report = verify_attestation(&proof, &seal, &VerificationPolicy::default(), Some(&trust));
    assert!(!report.is_valid);
    assert!(
        report.errors.iter().any(|error| error.contains("chainId")),
        "{:?}",
        report.errors
    );
}

#[test]
fn bundle_requires_embedded_binding_when_snapshot_names_one() {
    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let seal = binding_seal();
    let proof = sign_seal(&seal, &keypair, &options()).unwrap();
    let binding = test_binding(&keypair, &seal);
    let mut trust = trust_for(&keypair, &seal.author_address);
    trust.upsert(binding.to_trusted_key(None).unwrap()).unwrap();
    let snapshot = TrustSnapshot::from_trusted_key(
        trust.find(&seal.author_address, &keypair.key_id()).unwrap(),
        Some(trust.canonical_hash().unwrap()),
    )
    .unwrap();
    let bundle = EvidenceBundle::new(seal, proof, None, Some(snapshot), None).unwrap();
    let report = bundle.verify(&VerificationPolicy::default(), Some(&trust));
    assert!(!report.is_valid);
    assert!(report
        .errors
        .iter()
        .any(|error| error.contains("does not embed it")));
}

#[test]
fn with_key_binding_rejects_a_different_pqc_key() {
    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let other = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let seal = binding_seal();
    let proof = sign_seal(&seal, &keypair, &options()).unwrap();
    let binding = test_binding(&other, &seal);
    let bundle = EvidenceBundle::new(seal, proof, None, None, None).unwrap();
    let error = bundle.with_key_binding(binding).unwrap_err().to_string();
    assert!(error.contains("keyId"), "{error}");
}

#[test]
fn evidence_report_renders_and_escapes_html() {
    let (mut bundle, trust) = evidence_bundle();
    bundle.notes = Some("<script>alert('x')</script>".to_string());
    let report = bundle.verify(&VerificationPolicy::default(), Some(&trust));
    assert!(report.is_valid, "{:?}", report);
    let html = render_evidence_report(&bundle, &report, Some(&trust)).unwrap();
    assert!(html.contains("PASS"), "verdict missing");
    assert!(html.contains(&bundle.bundle_hash().unwrap()));
    assert!(html.contains("Wallet key binding") || bundle.key_binding.is_none());
    assert!(!html.contains("<script>alert('x')</script>"));
    assert!(html.contains("&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;"));
}

#[test]
fn evidence_pack_writes_manifest_and_hashes() {
    use sha2::{Digest, Sha256};
    let (bundle, trust) = evidence_bundle();
    let bundle_bytes = bundle.to_json_pretty().expect("bundle JSON").into_bytes();
    let report = bundle.verify(&VerificationPolicy::default(), Some(&trust));
    assert!(report.is_valid, "{:?}", report);
    let dir = tempfile::tempdir().expect("temp dir");
    let pack = write_evidence_pack(
        &bundle,
        &bundle_bytes,
        &report,
        Some(&trust),
        None,
        None,
        dir.path(),
        false,
    )
    .expect("evidence pack");
    assert!(pack.valid);
    assert!(!pack.timestamp);
    assert!(!pack.manifest_signed);
    assert!(pack.files.len() >= 6);
    for file in &pack.files {
        let bytes = std::fs::read(dir.path().join(&file.name)).expect("pack file");
        let hash = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
        assert_eq!(file.sha256, hash, "{}", file.name);
    }
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(&pack.manifest).expect("manifest")).expect("JSON");
    assert_eq!(manifest["type"], "DkgPqcEvidencePack");
    assert_eq!(manifest["verification"]["valid"], true);
    assert_eq!(
        manifest["bundleFileSha256"],
        format!("sha256:{}", hex::encode(Sha256::digest(&bundle_bytes)))
    );
    assert!(manifest["timestamp"].is_null());
    assert!(manifest["files"].as_array().unwrap().len() >= 6);
    let verified = verify_evidence_pack(
        dir.path(),
        &VerificationPolicy::default(),
        Some(&trust),
        false,
    )
    .expect("pack verification");
    assert!(verified.valid, "{:?}", verified.errors);
    assert_eq!(verified.files_checked, pack.files.len());
    assert!(!verified.timestamp);

    let proof_path = dir.path().join("proof.json");
    let original_proof = std::fs::read(&proof_path).expect("proof");
    std::fs::write(&proof_path, b"{}").expect("tamper proof");
    let tampered = verify_evidence_pack(
        dir.path(),
        &VerificationPolicy::default(),
        Some(&trust),
        false,
    )
    .expect("pack verification");
    assert!(!tampered.valid);
    assert!(tampered
        .errors
        .iter()
        .any(|error| error.contains("proof.json: SHA-256")));
    std::fs::write(&proof_path, original_proof).expect("restore proof");

    assert!(write_evidence_pack(
        &bundle,
        &bundle_bytes,
        &report,
        Some(&trust),
        None,
        None,
        dir.path(),
        false
    )
    .is_err());

    let mut manifest_value: Value =
        serde_json::from_slice(&std::fs::read(&pack.manifest).expect("manifest")).expect("JSON");
    manifest_value["files"].as_array_mut().expect("files").push(
        json!({"name": "../escape", "sha256": format!("sha256:{}", "00".repeat(32)), "bytes": 0}),
    );
    manifest_value["files"].as_array_mut().expect("files").push(
        json!({"name": "proof.json", "sha256": format!("sha256:{}", "00".repeat(32)), "bytes": 0}),
    );
    std::fs::write(
        &pack.manifest,
        serde_json::to_vec_pretty(&manifest_value).expect("manifest JSON"),
    )
    .expect("write manifest");
    let traversal = verify_evidence_pack(
        dir.path(),
        &VerificationPolicy::default(),
        Some(&trust),
        false,
    )
    .expect("pack verification");
    assert!(!traversal.valid);
    assert!(traversal
        .errors
        .iter()
        .any(|error| error.contains("unsafe pack file name")));
    assert!(traversal
        .errors
        .iter()
        .any(|error| error.contains("duplicate pack file name")));
}

#[test]
fn evidence_pack_manifest_signature_detects_tampering() {
    let (bundle, trust, keypair) = evidence_bundle_with_key();
    let bundle_bytes = bundle.to_json_pretty().expect("bundle JSON").into_bytes();
    let report = bundle.verify(&VerificationPolicy::default(), Some(&trust));
    assert!(report.is_valid, "{:?}", report);
    let dir = tempfile::tempdir().expect("temp dir");
    let pack = write_evidence_pack(
        &bundle,
        &bundle_bytes,
        &report,
        Some(&trust),
        None,
        Some(&keypair),
        dir.path(),
        false,
    )
    .expect("signed evidence pack");
    assert!(pack.valid);
    assert!(pack.manifest_signed);
    assert_eq!(
        pack.manifest_key_id.as_deref(),
        Some(keypair.key_id().as_str())
    );
    assert!(dir.path().join("manifest.sig.json").is_file());

    let verified = verify_evidence_pack(
        dir.path(),
        &VerificationPolicy::default(),
        Some(&trust),
        true,
    )
    .expect("signed pack verification");
    assert!(verified.valid, "{:?}", verified.errors);
    assert!(verified.manifest_signed);

    let manifest_path = dir.path().join("manifest.json");
    let mut manifest: Value =
        serde_json::from_slice(&std::fs::read(&manifest_path).expect("manifest")).expect("JSON");
    manifest["verification"]["valid"] = json!(false);
    std::fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).expect("manifest JSON"),
    )
    .expect("tamper manifest");
    let tampered = verify_evidence_pack(
        dir.path(),
        &VerificationPolicy::default(),
        Some(&trust),
        true,
    )
    .expect("tampered pack verification");
    assert!(!tampered.valid);
    assert!(tampered
        .errors
        .iter()
        .any(|error| error.contains("manifest signature")));

    std::fs::remove_file(dir.path().join("manifest.sig.json")).expect("remove signature");
    let missing = verify_evidence_pack(
        dir.path(),
        &VerificationPolicy::default(),
        Some(&trust),
        true,
    )
    .expect("unsigned pack verification");
    assert!(!missing.valid);
    assert!(missing
        .errors
        .iter()
        .any(|error| error.contains("manifest.sig.json is required")));

    let other_dir = tempfile::tempdir().expect("temp dir");
    let other_key = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    assert!(write_evidence_pack(
        &bundle,
        &bundle_bytes,
        &report,
        Some(&trust),
        None,
        Some(&other_key),
        other_dir.path(),
        false,
    )
    .is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bundle_verify_online_recomputes_the_dkg_seal() {
    use pqc_dkg_signer::{
        ka_number_from_reserved, structured_merkle_root_v10, DkgAuthorAttestation, DkgQuadTerms,
    };

    let quad = DkgQuadTerms {
        subject: "<urn:test:s>".to_string(),
        predicate: "<urn:test:p>".to_string(),
        object: "\"one\"".to_string(),
    };
    let root = structured_merkle_root_v10(std::slice::from_ref(&quad), &[]).unwrap();
    let mut seal = binding_seal();
    seal.context_graph_id = "cg:evidence".to_string();
    seal.ka_name = Some("pack-001".to_string());
    seal.merkle_root = format!("0x{}", hex::encode(root));
    seal.reserved_ka_id = "1".to_string();
    seal.chain_id = 84532;
    seal.kav10_address = format!("0x{}", "bb".repeat(20));
    let attestation = DkgAuthorAttestation::new(
        &seal.merkle_root,
        &seal.author_address,
        1,
        &seal.reserved_ka_id,
        seal.chain_id,
        &seal.kav10_address,
    )
    .unwrap();
    seal.eip712_digest = attestation.eip712_digest().unwrap();
    let digest: [u8; 32] = hex::decode(seal.eip712_digest.trim_start_matches("0x"))
        .unwrap()
        .try_into()
        .unwrap();

    use k256::ecdsa::SigningKey;
    let wallet = SigningKey::from_slice(&hex::decode(TEST_SECP256K1_KEY).unwrap()).unwrap();
    let (signature, recovery_id) = wallet.sign_prehash_recoverable(&digest);
    let author_r = format!("0x{}", hex::encode(signature.r().to_bytes()));
    let mut vs = signature.s().to_bytes();
    if recovery_id.to_byte() & 1 == 1 {
        vs[0] |= 0x80;
    }
    let author_vs = format!("0x{}", hex::encode(vs));
    assert_eq!(ka_number_from_reserved(&seal.reserved_ka_id).unwrap(), 1);

    let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
    let proof = sign_seal(&seal, &keypair, &options()).unwrap();
    let binding = test_binding(&keypair, &seal);
    let binding_literal = serde_json::to_string(&serde_json::to_string(&binding).unwrap()).unwrap();
    let r_literal = format!(
        "\"{}\"^^<http://www.w3.org/2001/XMLSchema#hexBinary>",
        author_r.trim_start_matches("0x")
    );
    let vs_literal = format!(
        "\"{}\"^^<http://www.w3.org/2001/XMLSchema#hexBinary>",
        author_vs.trim_start_matches("0x")
    );
    let bundle = EvidenceBundle::new(seal.clone(), proof, None, None, None)
        .unwrap()
        .with_key_binding(binding)
        .unwrap();

    let graph = format!(
        "did:dkg:context-graph:cg:evidence/_shared_memory/{}/1",
        TEST_AUTHOR.to_lowercase()
    );
    let metadata_graph = graph.clone();
    let app = Router::new()
        .route(
            "/api/knowledge-assets/{identifier}",
            get(move || {
                let graph = metadata_graph.clone();
                async move { Json(json!({"state": "promoted", "assertionGraph": graph})) }
            }),
        )
        .route(
            "/api/query",
            post(move |Json(body): Json<Value>| {
                let sparql = body["sparql"].as_str().unwrap_or_default().to_string();
                let binding_literal = binding_literal.clone();
                let r_literal = r_literal.clone();
                let vs_literal = vs_literal.clone();
                async move {
                    if sparql.contains("LCASE") {
                        Json(json!({"result": {"bindings": [
                            {"p": "http://dkg.io/ontology/authorAttestationR", "o": r_literal},
                            {"p": "http://dkg.io/ontology/authorAttestationVS", "o": vs_literal}
                        ]}}))
                    } else if sparql.contains("/_meta") {
                        // Exact lowercase subject is intentionally absent; the
                        // verifier must fall back to the case-insensitive query.
                        Json(json!({"result": {"bindings": []}}))
                    } else if sparql.contains("keyrevocation") {
                        Json(json!({"result": {"bindings": []}}))
                    } else if sparql.contains("keybinding") {
                        Json(json!({"result": {"bindings": [
                            {"p": "http://dkg.io/ontology/pqcKeyBinding", "o": binding_literal}
                        ]}}))
                    } else {
                        Json(json!({"result": {"bindings": [{
                            "s": {"type": "uri", "value": "urn:test:s"},
                            "p": {"type": "uri", "value": "urn:test:p"},
                            "o": {"type": "literal", "value": "one"}
                        }]}}))
                    }
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = tempfile::tempdir().unwrap();
    let bundle_path = dir.path().join("bundle.json");
    std::fs::write(
        &bundle_path,
        serde_json::to_vec_pretty(&bundle).expect("bundle JSON"),
    )
    .unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_pqc-dkg-signer"))
        .arg("bundle-verify-online")
        .arg("--bundle")
        .arg(&bundle_path)
        .arg("--context-graph")
        .arg("cg:evidence")
        .arg("--proxy")
        .arg(format!("http://{addr}"))
        .arg("--verify-seal")
        .arg("--json")
        .output()
        .expect("run signer");
    assert!(
        output.status.success(),
        "status={:?} stderr={} stdout={}",
        output.status,
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("verifier JSON");
    assert_eq!(value["valid"], true, "{value}");
    assert_eq!(value["dkgSeal"]["valid"], true, "{value}");
    assert_eq!(value["dkgSeal"]["quads"], 1);
    server.abort();
}
