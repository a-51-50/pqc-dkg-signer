# Changelog

All notable changes to `pqc-dkg-signer` are recorded here.

## [0.1.6] - 2026-12-07

### Security

- Validate context-graph, KA-name and assertion-graph IRIs before SPARQL
  interpolation.
- Use checked addition when decoding the ABI array offset.
- Label the public test key and replace the placeholder repository metadata.

### Tests

- Added unsafe-IRI rejection coverage (90 default / 93 SLH-DSA tests).

## [0.1.5] - 2026-12-07

### Fixed

- `bundle-verify-online --verify-seal` now falls back to a case-insensitive
  `_meta` subject match, so the default publisher path works even though bundles
  normalize the author to lowercase while DKG preserves EIP-55 casing.
- Key-binding `chainId` is stored on the trusted key and must match the seal;
  a binding signed for another chain no longer authorizes a proof.
- `dkg-verify-onchain` separates `--expected-author` from `--expected-owner`, so
  an NFT transfer no longer hides the `KnowledgeAssetCreated` event.
- `fetch_key_revocation` selects the revocation with the latest `revokedAt`
  instead of the first one returned by the node.
- `verify.ps1 -Audit` and the CI audit job check both runtime projects.

### Tests

- CLI test exercises the default `_meta` fetch path; added chain-scope and
  latest-revocation tests (89 default / 92 SLH-DSA).

## [0.1.4] - 2026-12-06

### Added

- `bundle-verify-online --verify-seal` now recomputes the DKG V10 Merkle root
  and verifies the EIP-712 author attestation in the same run. Use
  `--author-r/--author-vs` on a replica without the publisher `_meta` seal;
  `--private-root` is repeatable.
- A CLI integration test drives the real binary against a mock DKG binding,
  revocation and quad endpoint (87 default / 90 SLH-DSA tests).

## [0.1.3] - 2026-12-05

### Security

- Upgraded `k256` 0.13 to 0.14, replacing `crypto-bigint` 0.5.5 with 0.7.11
  (RUSTSEC-2026-0387, timing variability in constant-time operations).
- Disabled the `pqcrypto-mldsa` AVX2/NEON dev features
  (RUSTSEC-2026-0586 applies to the AVX2 verifier). The crate is test-only;
  production signing/verification uses `fips204` and optional `slh-dsa`.
- Added `.cargo/audit.toml` documenting the dev-only audit ignore. `cargo audit`
  now exits clean apart from unmaintained-crate warnings.

### Tests

- Added deterministic high-S rejection tests for wallet and compact author
  signatures after the `k256` API change (84 default / 87 SLH-DSA tests).

## [0.1.2] - 2026-12-05

### Added

- Cross-node verification: when a synced replica has the anchored VM quads but
  no KA lifecycle metadata, `dkg-verify-online` derives the V10
  `_verifiable_memory/{author}/{number}` graph from the seal fields. The
  recomputed root makes the fallback self-verifying.
- Regression tests for multi-root `getMerkleRoots` stacks, 200-block
  `eth_getLogs` chunking, checksummed `_meta` subjects, direct DKG bearer auth
  and the VM-graph fallback (82 default / 85 SLH-DSA tests).
- Live two-node validation on Base Sepolia: a second author/node published a
  KA, the first node synced it, and cross-node seal verification plus a full
  PQC bundle, report, signed pack and FreeTSA timestamp all passed.
- Clarified that the seal's `kav10Address` is the lifecycle EIP-712 contract,
  not the `DKGKnowledgeAssets` storage contract used for root/owner reads.

## [0.1.1] - 2026-12-05

### Fixed

- `getMerkleRoots` decoding now matches the V10 `(publisher, merkleRoot,
  timestamp)[]` tuple array instead of a raw `bytes32[]`.
- `KnowledgeAssetCreated` replays read the root from the second ABI head slot.
- `eth_getLogs` is chunked into 200-block ranges for public Base RPCs.
- `_meta` subject lookup preserves the checksummed author casing.
- Live DKG verification uses the packed `reservedKaId` from the seal.
- VM assertion-graph reads no longer use the SWM-only scoped suffix.
- On-chain and online verification now use a proper webpki HTTPS client.

### Added

- `--dkg-token` / `DKG_BEARER_TOKEN` for direct local DKG API access without a
  proxy.
- Live Base Sepolia end-to-end verification: two VM mints, independent root and
  EIP-712 author recovery, live on-chain root/owner/event checks, PQC bundle,
  signed pack and FreeTSA RFC 3161 CMS/TSA validation.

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
