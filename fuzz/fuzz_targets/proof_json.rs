#![no_main]

use libfuzzer_sys::fuzz_target;
use pqc_dkg_signer::PqcSealAttestation;

fuzz_target!(|data: &[u8]| {
    if data.len() > 1_000_000 {
        return;
    }
    if let Ok(proof) = serde_json::from_slice::<PqcSealAttestation>(data) {
        let _ = proof.validate_common();
        let _ = proof.canonical_signing_bytes();
        let _ = proof.to_json_pretty();
    }
});
