//! NIST ACVP ML-DSA-65 known-answer tests.
//!
//! Fixture generated from `usnistgov/ACVP-Server` gen-val FIPS204 JSON,
//! filtered to ML-DSA-65 and the `external` / `pure` signature interface.
//! The fixture records the source and keeps both passing and failing
//! verification cases.

use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Fixture {
    parameter_set: String,
    key_gen: Vec<KeyGenCase>,
    sig_gen_deterministic: Vec<SigGenCase>,
    sig_gen_randomized: Vec<SigGenCase>,
    sig_ver: Vec<SigVerCase>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyGenCase {
    tc_id: u32,
    seed: String,
    pk: String,
    sk: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SigGenCase {
    tc_id: u32,
    message: String,
    sk: String,
    context: String,
    signature: String,
    #[serde(default)]
    rnd: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SigVerCase {
    tc_id: u32,
    pk: String,
    message: String,
    context: String,
    signature: String,
    test_passed: bool,
}

fn decode(value: &str) -> Vec<u8> {
    hex::decode(value).expect("fixture hex")
}

fn private_key(value: &str) -> ml_dsa_65::PrivateKey {
    let bytes: [u8; 4032] = decode(value).try_into().expect("ML-DSA-65 sk length");
    ml_dsa_65::PrivateKey::try_from_bytes(bytes).expect("valid ML-DSA-65 sk")
}

fn public_key(value: &str) -> ml_dsa_65::PublicKey {
    let bytes: [u8; 1952] = decode(value).try_into().expect("ML-DSA-65 pk length");
    ml_dsa_65::PublicKey::try_from_bytes(bytes).expect("valid ML-DSA-65 pk")
}

#[test]
fn nist_acvp_ml_dsa_65_keygen() {
    let fixture: Fixture = serde_json::from_str(include_str!("fixtures/acvp_ml_dsa_65.json"))
        .expect("ACVP fixture JSON");
    assert_eq!(fixture.parameter_set, "ML-DSA-65");
    for case in &fixture.key_gen {
        let seed: [u8; 32] = decode(&case.seed)
            .try_into()
            .unwrap_or_else(|_| panic!("tc {} seed length", case.tc_id));
        let (public, private) = ml_dsa_65::KG::keygen_from_seed(&seed);
        assert_eq!(
            public.into_bytes().to_vec(),
            decode(&case.pk),
            "tc {} public key",
            case.tc_id
        );
        assert_eq!(
            private.into_bytes().to_vec(),
            decode(&case.sk),
            "tc {} private key",
            case.tc_id
        );
    }
}

#[test]
fn nist_acvp_ml_dsa_65_deterministic_siggen() {
    let fixture: Fixture = serde_json::from_str(include_str!("fixtures/acvp_ml_dsa_65.json"))
        .expect("ACVP fixture JSON");
    for case in &fixture.sig_gen_deterministic {
        let private = private_key(&case.sk);
        let signature = private
            .try_sign_with_seed(&[0u8; 32], &decode(&case.message), &decode(&case.context))
            .unwrap_or_else(|error| panic!("tc {} sign: {error}", case.tc_id));
        assert_eq!(
            signature.to_vec(),
            decode(&case.signature),
            "tc {} deterministic signature",
            case.tc_id
        );
    }
}

#[test]
fn nist_acvp_ml_dsa_65_randomized_siggen() {
    let fixture: Fixture = serde_json::from_str(include_str!("fixtures/acvp_ml_dsa_65.json"))
        .expect("ACVP fixture JSON");
    for case in &fixture.sig_gen_randomized {
        let rnd: [u8; 32] = decode(case.rnd.as_deref().expect("rnd"))
            .try_into()
            .unwrap_or_else(|_| panic!("tc {} rnd length", case.tc_id));
        let private = private_key(&case.sk);
        let signature = private
            .try_sign_with_seed(&rnd, &decode(&case.message), &decode(&case.context))
            .unwrap_or_else(|error| panic!("tc {} sign: {error}", case.tc_id));
        assert_eq!(
            signature.to_vec(),
            decode(&case.signature),
            "tc {} randomized signature",
            case.tc_id
        );
    }
}

#[test]
fn nist_acvp_ml_dsa_65_sigver() {
    let fixture: Fixture = serde_json::from_str(include_str!("fixtures/acvp_ml_dsa_65.json"))
        .expect("ACVP fixture JSON");
    let mut passed = 0;
    let mut rejected = 0;
    for case in &fixture.sig_ver {
        let public = public_key(&case.pk);
        let signature: [u8; 3309] = decode(&case.signature)
            .try_into()
            .unwrap_or_else(|_| panic!("tc {} signature length", case.tc_id));
        let valid = public.verify(&decode(&case.message), &signature, &decode(&case.context));
        assert_eq!(
            valid, case.test_passed,
            "tc {} verification expectation",
            case.tc_id
        );
        if valid {
            passed += 1;
        } else {
            rejected += 1;
        }
    }
    assert!(passed > 0, "fixture must contain passing cases");
    assert!(rejected > 0, "fixture must contain rejected cases");
}
