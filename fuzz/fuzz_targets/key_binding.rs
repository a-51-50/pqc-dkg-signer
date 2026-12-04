#![no_main]

use libfuzzer_sys::fuzz_target;
use pqc_dkg_signer::{PqcKeyBinding, PqcKeyRevocation};

fuzz_target!(|data: &[u8]| {
    if data.len() > 1_000_000 {
        return;
    }
    if let Ok(binding) = serde_json::from_slice::<PqcKeyBinding>(data) {
        let _ = binding.validate_unsigned();
        let _ = binding.validate_signed();
        let _ = binding.typed_data();
        let _ = binding.quads();
        let _ = binding.binding_hash();
    }
    if let Ok(revocation) = serde_json::from_slice::<PqcKeyRevocation>(data) {
        let _ = revocation.validate_unsigned();
        let _ = revocation.validate_signed();
        let _ = revocation.typed_data();
        let _ = revocation.quads();
        let _ = revocation.revocation_hash();
    }
});
