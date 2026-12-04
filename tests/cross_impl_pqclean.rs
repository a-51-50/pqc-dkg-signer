//! Cross-implementation ML-DSA-65 checks against PQClean C (`pqcrypto-mldsa`).
//!
//! `fips204` remains the production implementation. This test proves that keys
//! and detached signatures interoperate with an independent C implementation in
//! both directions under the DKG context string.

use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes};
use pqcrypto_mldsa::mldsa65;
use pqcrypto_traits::sign::{
    DetachedSignature as DetachedSignatureTrait, PublicKey as PublicKeyTrait,
};

const CONTEXT: &[u8] = b"DKG-PQC-SEAL-V1";
const MESSAGE: &[u8] = b"PQClean cross-implementation ML-DSA-65 test";

#[test]
fn pqclean_signatures_interoperate_with_fips204() {
    // PQClean -> fips204
    let (pqclean_public, pqclean_secret) = mldsa65::keypair();
    let pqclean_signature = mldsa65::detached_sign_ctx(MESSAGE, CONTEXT, &pqclean_secret);
    let public_bytes: [u8; 1952] = pqclean_public
        .as_bytes()
        .try_into()
        .expect("PQClean public key length");
    let signature_bytes: [u8; 3309] = pqclean_signature
        .as_bytes()
        .try_into()
        .expect("PQClean signature length");
    let public = ml_dsa_65::PublicKey::try_from_bytes(public_bytes).expect("fips204 public key");
    assert!(
        fips204::traits::Verifier::verify(&public, MESSAGE, &signature_bytes, CONTEXT),
        "fips204 must verify a PQClean signature"
    );
    assert!(
        !fips204::traits::Verifier::verify(&public, b"tampered", &signature_bytes, CONTEXT),
        "tampered message must fail"
    );

    // fips204 -> PQClean
    let seed = [9u8; 32];
    let (fips_public, fips_private) = ml_dsa_65::KG::keygen_from_seed(&seed);
    let fips_signature = fips204::traits::Signer::try_sign(&fips_private, MESSAGE, CONTEXT)
        .expect("fips204 signature");
    let fips_public_bytes = fips_public.into_bytes();
    let pqclean_public =
        mldsa65::PublicKey::from_bytes(fips_public_bytes.as_slice()).expect("PQClean public key");
    let pqclean_signature = mldsa65::DetachedSignature::from_bytes(fips_signature.as_slice())
        .expect("PQClean signature");
    assert!(
        mldsa65::verify_detached_signature_ctx(
            &pqclean_signature,
            MESSAGE,
            CONTEXT,
            &pqclean_public
        )
        .is_ok(),
        "PQClean must verify a fips204 signature"
    );
    assert!(
        mldsa65::verify_detached_signature_ctx(
            &pqclean_signature,
            b"tampered",
            CONTEXT,
            &pqclean_public
        )
        .is_err(),
        "tampered message must fail in PQClean"
    );
}
