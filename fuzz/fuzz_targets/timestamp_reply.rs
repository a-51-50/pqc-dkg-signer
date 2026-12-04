#![no_main]

use libfuzzer_sys::fuzz_target;
use pqc_dkg_signer::parse_timestamp_reply;

fuzz_target!(|data: &[u8]| {
    // The DER parser must reject malformed TSA replies without panicking.
    let _ = parse_timestamp_reply(data);
});
