#![no_main]

use libfuzzer_sys::fuzz_target;
use pqc_dkg_signer::{structured_merkle_root_v10, DkgQuadTerms};

fuzz_target!(|data: &[u8]| {
    if let Ok(quads) = serde_json::from_slice::<Vec<DkgQuadTerms>>(data) {
        if quads.len() <= 10_000 {
            let _ = structured_merkle_root_v10(&quads, &[]);
        }
    }
    // Also exercise term formatting for arbitrary UTF-8 without JSON parsing.
    let term = String::from_utf8_lossy(data).to_string();
    let quad = DkgQuadTerms {
        subject: term.clone(),
        predicate: term.clone(),
        object: term,
    };
    let _ = structured_merkle_root_v10(&[quad], &[]);
});
