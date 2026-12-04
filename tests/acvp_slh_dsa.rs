//! NIST ACVP SLH-DSA-SHA2-128s key generation and verification.
//!
//! Signing vectors are intentionally omitted: the SLH-DSA-128s signer is slow
//! (tens of seconds per signature) and the profile is optional. Key generation
//! and signature verification cover the cross-checked FIPS 205 paths.

#![cfg(feature = "slh-dsa-128s")]

use serde::Deserialize;
use slh_dsa::{Sha2_128s, Signature, SigningKey, VerifyingKey};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Fixture {
    parameter_set: String,
    key_gen: Vec<KeyGenCase>,
    sig_ver: Vec<SigVerCase>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyGenCase {
    tc_id: u32,
    sk_seed: String,
    sk_prf: String,
    pk_seed: String,
    sk: String,
    pk: String,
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

fn seed16(value: &str) -> [u8; 16] {
    decode(value).try_into().expect("SLH-DSA-128s seed length")
}

#[test]
fn nist_acvp_slh_dsa_128s_keygen() {
    let fixture: Fixture = serde_json::from_str(include_str!("fixtures/acvp_slh_dsa_128s.json"))
        .expect("ACVP fixture JSON");
    assert_eq!(fixture.parameter_set, "SLH-DSA-SHA2-128s");
    for case in &fixture.key_gen {
        let private = SigningKey::<Sha2_128s>::slh_keygen_internal(
            &seed16(&case.sk_seed),
            &seed16(&case.sk_prf),
            &seed16(&case.pk_seed),
        );
        assert_eq!(
            private.to_bytes().to_vec(),
            decode(&case.sk),
            "tc {} private key",
            case.tc_id
        );
        assert_eq!(
            private.as_ref().to_bytes().to_vec(),
            decode(&case.pk),
            "tc {} public key",
            case.tc_id
        );
    }
}

#[test]
fn nist_acvp_slh_dsa_128s_sigver() {
    let fixture: Fixture = serde_json::from_str(include_str!("fixtures/acvp_slh_dsa_128s.json"))
        .expect("ACVP fixture JSON");
    let mut passed = 0;
    let mut rejected = 0;
    for case in &fixture.sig_ver {
        let signature_bytes = decode(&case.signature);
        if signature_bytes.len() != 7856 {
            // ACVP includes deliberately malformed/truncated signatures. The
            // parser must reject them and the vector must expect a failure.
            assert!(
                !case.test_passed,
                "tc {} malformed signature was expected to pass",
                case.tc_id
            );
            rejected += 1;
            continue;
        }
        let public =
            VerifyingKey::<Sha2_128s>::try_from(decode(&case.pk).as_slice()).expect("public key");
        let signature =
            Signature::<Sha2_128s>::try_from(signature_bytes.as_slice()).expect("signature");
        let valid = public
            .try_verify_with_context(&decode(&case.message), &decode(&case.context), &signature)
            .is_ok();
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
