# Changelog

All notable changes to `pqc-dkg-signer` are recorded here.

## [0.1.0] - 2026-12-05

### Added

- Detached ML-DSA-65 (FIPS 204) seal attestations over DKG V10 finalize
  responses; optional SLH-DSA-128s (FIPS 205) feature.
- Canonical signing bytes, profile policy, expiry/skew checks, nonce and domain
  binding.
- Argon2id + AES-256-GCM encrypted key files with authenticated headers, Unix
  `0600` creation, 1 MiB input cap and `key-rekey`.
- Windows DPAPI key protection: `key-protect`, `key-unprotect` and signing
  without a passphrase.
- Wallet-signed EIP-712 key bindings, revocations, rotation plan/apply and a
  trust-store cache with hash pinning.
- Independent DKG V10 verifier: structured Merkle root, compact EIP-712 author
  recovery, SWM quads and `_meta` seal fetch.
- Plain EVM JSON-RPC on-chain checks (`eth_chainId`, `getMerkleRoots`, `ownerOf`,
  `eth_getLogs`) with mock-RPC coverage.
- Evidence bundle, escaped printable HTML report and portable evidence pack with
  exact bundle bytes and SHA-256 manifest.
- Optional detached PQC signature over the pack manifest and a `bundle-pack-verify`
  command with path, symlink, duplicate, hash, bundle and timestamp checks.
- RFC 3161 timestamp client (`bundle-timestamp`, `bundle-timestamp-verify`),
  DER request/response parsing, nonce/imprint binding, strict HTTPS, no
  redirects, 4 MiB streamed cap and optional OpenSSL CMS/TSA-chain verification.
- Companion DKG Knowledge Asset publishing and async publisher job polling.
- NIST ACVP ML-DSA-65 and SLH-DSA-128s vectors, RustCrypto/PQClean interop,
  OpenSSL TSA interop, mTLS proxy handshake and cargo-fuzz targets.

### Security

- Fail-closed verification: malformed, untrusted, expired, revoked or
  mismatched evidence is never "probably valid".
- TSA URLs with credentials are rejected; TSA replies must use the exact
  `application/timestamp-reply` media type.
- Pack verification streams file hashes and rejects unsafe paths, symlinks and
  duplicate names.
- DPAPI uses a fixed application entropy; the FFI module is the only allowed
  `unsafe` code and the rest of the crate denies unsafe code.

### Known limitations

- Not a FIPS 140-3 validated module.
- DPAPI is user-scoped at-rest protection, not an HSM. PKCS#11/HSM needs a
  PQC-capable token.
- `dkg-verify-onchain` is mock-tested; a funded testnet deployment is pending.
- `bundle-verify-online` checks DKG binding/revocation; independent root and
  on-chain checks are separate commands.
- Pure-Rust CMS verification is delegated to `openssl ts -verify` via
  `--tsa-ca`.
