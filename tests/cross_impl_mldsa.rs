//! Cross-implementation ML-DSA-65 checks against RustCrypto `ml-dsa`.
//!
//! `fips204` remains the production implementation. These tests prove that its
//! keys, signatures and context handling interoperate with an independent
//! FIPS 204 implementation.

use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Keypair, MlDsa65, Seed, Signature, SigningKey,
    VerifyingKey,
};

const CONTEXT: &[u8] = b"DKG-PQC-SEAL-V1";

#[test]
fn keygen_and_signatures_interoperate_with_rustcrypto() {
    let seed_bytes = [7u8; 32];
    let (public, private) = ml_dsa_65::KG::keygen_from_seed(&seed_bytes);

    let seed = Seed::try_from(seed_bytes.as_slice()).expect("32-byte ML-DSA seed");
    let rustcrypto_signing = SigningKey::<MlDsa65>::from_seed(&seed);
    let rustcrypto_public_bytes = rustcrypto_signing.verifying_key().encode();
    assert_eq!(
        rustcrypto_public_bytes.as_slice(),
        public.clone().into_bytes().as_slice(),
        "independent key generation must agree"
    );

    let message = b"DKG V10 eip712Digest and merkleRoot cross-implementation test";

    // fips204 -> RustCrypto
    let fips_signature =
        fips204::traits::Signer::try_sign(&private, message, CONTEXT).expect("fips204 sign");
    let encoded = EncodedSignature::<MlDsa65>::try_from(fips_signature.as_slice())
        .expect("signature encoding");
    let rustcrypto_signature = Signature::<MlDsa65>::decode(&encoded).expect("signature decode");
    assert!(
        rustcrypto_signing.verifying_key().verify_with_context(
            message,
            CONTEXT,
            &rustcrypto_signature
        ),
        "RustCrypto must verify a fips204 signature"
    );
    assert!(
        !rustcrypto_signing.verifying_key().verify_with_context(
            b"different message",
            CONTEXT,
            &rustcrypto_signature
        ),
        "tampered message must fail"
    );

    // RustCrypto -> fips204
    let rustcrypto_signature = rustcrypto_signing
        .expanded_key()
        .sign_deterministic(message, CONTEXT)
        .expect("RustCrypto deterministic sign");
    let rustcrypto_bytes = rustcrypto_signature.encode();
    let fips_signature: [u8; 3309] = rustcrypto_bytes
        .as_slice()
        .try_into()
        .expect("ML-DSA-65 signature length");
    assert!(
        fips204::traits::Verifier::verify(&public, message, &fips_signature, CONTEXT),
        "fips204 must verify a RustCrypto signature"
    );
    assert!(
        !fips204::traits::Verifier::verify(&public, b"different message", &fips_signature, CONTEXT),
        "tampered message must fail in fips204"
    );

    // Decoding the RustCrypto verifying key must yield the same public key.
    let encoded_public = EncodedVerifyingKey::<MlDsa65>::try_from(public.into_bytes().as_slice())
        .expect("public key encoding");
    let decoded_public = VerifyingKey::<MlDsa65>::decode(&encoded_public);
    assert_eq!(
        decoded_public.encode().as_slice(),
        rustcrypto_public_bytes.as_slice()
    );
}
