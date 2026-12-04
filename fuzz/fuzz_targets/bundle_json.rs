#![no_main]

use libfuzzer_sys::fuzz_target;
use pqc_dkg_signer::{EvidenceBundle, VerificationPolicy};

fuzz_target!(|data: &[u8]| {
    if data.len() > 1_000_000 {
        return;
    }
    if let Ok(bundle) = serde_json::from_slice::<EvidenceBundle>(data) {
        let policy = VerificationPolicy {
            require_key_binding: false,
            ..VerificationPolicy::default()
        };
        let _ = bundle.verify(&policy, None);
        let _ = bundle.bundle_hash();
    }
});
