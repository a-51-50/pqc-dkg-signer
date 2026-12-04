# Fuzz targets

These targets exercise the parsers and pure verifier paths:

| Target | Coverage |
|---|---|
| `proof_json` | `PqcSealAttestation` JSON, shape validation, canonical bytes |
| `bundle_json` | `EvidenceBundle` JSON, bundle verification, bundle hash |
| `merkle_quads` | JSON quads and arbitrary term strings through V10 Merkle |
| `key_binding` | key binding + revocation JSON, signatures, typed data, quads |
| `timestamp_reply` | DER RFC 3161 `TimeStampResp`, CMS token and TSTInfo parsing |

Requirements: nightly Rust, `cargo-fuzz`, and the platform C toolchain. On
Windows the aws-lc-rs dependency also needs NASM in `PATH`.

```powershell
cargo install cargo-fuzz
cargo +nightly fuzz list
cargo +nightly fuzz run proof_json -- -max_total_time=60
cargo +nightly fuzz run bundle_json -- -max_total_time=60
cargo +nightly fuzz run merkle_quads -- -max_total_time=60
cargo +nightly fuzz run key_binding -- -max_total_time=60
cargo +nightly fuzz run timestamp_reply -- -max_total_time=60
```

Corpora and artifacts are git-ignored. A crash is a release blocker; save the
input and add a deterministic regression test under `tests/`.
