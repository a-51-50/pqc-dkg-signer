# pqc-dkg-signer

Standalone Rust project for **DKG-native post-quantum seal attestations**.

This is deliberately not a generic "sign some JSON-LD" library. OriginTrail DKG V10
already commits a Knowledge Asset through:

- a canonical n-quads Merkle root (`merkleRoot`), and
- an EIP-712 author attestation (`eip712Digest`).

`pqc-dkg-signer` adds a detached ML-DSA-65 (FIPS 204) co-signature over that DKG
digest and its context. The existing secp256k1 EIP-712 attestation remains the
classical identity; the PQC key is bound to the DKG author through a trust store
(or, later, a DKG key-binding record).

## Why detached?

Putting a signature *inside* the content that the signature covers is circular.
DKG's own seal solves this by storing the EIP-712 attestation in `_meta`, outside
the data Merkle root. This project follows the same pattern:

- the PQC **public key and key ID** belong in the committed data or a key-binding
  record;
- the PQC **signature** belongs in a companion evidence bundle / proof Knowledge
  Asset, not in the sealed data root.

The signature covers all proof metadata, including profile, author, chain,
contract, context graph, `reservedKaId`, `schemeVersion`, `merkleRoot`,
`eip712Digest`, `created`, `expires`, nonce and the public key. A profile
downgrade or timestamp edit therefore breaks verification.

## Quick start

```powershell
# 1. Generate an encrypted ML-DSA-65 key
$env:DKG_PQC_PASSPHRASE = "use-a-real-secret-from-a-secret-store"
cargo run -- keygen --out .\dev-key.bin

# 2. Register the public key for the DKG author
cargo run -- trust-add --trust .\trust.json --key .\dev-key.bin `
  --author 0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa `
  --label "Umanitek evidence signer"

# 3. Sign a DKG finalize response
cargo run -- sign --seal .\examples\seal.json --key .\dev-key.bin --out .\proof.json

# 4. Verify against the expected DKG seal and the trust store
cargo run -- verify --proof .\proof.json --seal .\examples\seal.json --trust .\trust.json

# 5. Package a companion evidence bundle
cargo run -- bundle-create --seal .\examples\seal.json --proof .\proof.json `
  --trust .\trust.json --ual "did:dkg:test/1" --out .\bundle.json

# 6. Verify the bundle
cargo run -- bundle-verify --bundle .\bundle.json --trust .\trust.json

# 7. Preview the DKG companion KA publish plan
cargo run -- bundle-publish --bundle .\bundle.json --trust .\trust.json `
  --context-graph "cg:evidence" --dry-run
```

`verify` and `bundle-verify` exit `0` for PASS and `2` for FAIL. By default a
matching, active key binding is required. `--allow-unbound` performs an explicit
integrity-only check and is intended for diagnostics, not production evidence.

Trust-store maintenance:

```powershell
cargo run -- trust-list   --trust .\trust.json
cargo run -- trust-revoke --trust .\trust.json --author 0x... --key-id sha256:...
```

## Companion evidence bundle

`EvidenceBundle` is the presentation artifact for the companion proof Knowledge
Asset. It contains:

- the expected DKG seal (`merkleRoot`, `eip712Digest`, author, chain, contract,
  context graph, `reservedKaId`, `schemeVersion`);
- the detached `PqcSealAttestation`;
- a data reference (optional UAL, KA name, root, author);
- an optional trust snapshot with public-key and trust-store hashes;
- optional notes.

The bundle is not a second signature over itself. Its authority comes from the
DKG seal plus the detached PQC proof; `bundle verify` also checks that its data
reference and trust snapshot match the signed material. A tampered bundle,
proof, root or trust snapshot fails verification.

## Publishing the companion KA

`bundle-publish` creates a companion DKG V10 Knowledge Asset through the local
PQC TLS proxy. It deliberately talks HTTP to the proxy (default
`http://127.0.0.1:8900`); the proxy owns the hybrid TLS leg and the DKG bearer
token.

It runs the DKG V10 lifecycle:

```text
POST /api/knowledge-assets              (create, finalize:false)
POST /api/knowledge-assets/{name}/wm/write
POST /api/knowledge-assets/{name}/wm/finalize
POST /api/knowledge-assets/{name}/swm/share
POST /api/knowledge-assets/{name}/vm/publish
```

The bundle is re-verified before any network call. The companion KA contains
RDF quads for the bundle JSON, bundle hash, data UAL, author, key ID and proof
profile. Use `--dry-run` to inspect the exact quads and URLs first.

```powershell
# through the local proxy (the proxy injects DKG_BEARER_TOKEN)
$env:DKG_PQC_PROXY_CLIENT_TOKEN = "local-client-token"  # optional
cargo run -- bundle-publish --bundle .\bundle.json --trust .\trust.json `
  --context-graph "cg:evidence" --proxy http://127.0.0.1:8900
```

This is the live integration path. It has been exercised against a local DKG
V10 node on testnet/mock chain through the proxy: create, write, finalize and
share succeeded, and the six companion quads were visible in SWM. The final
`vm/publish` step was blocked by that node's mock-chain publisher signer, so the
live run used `--stage-only` to stop after share. A real funded EVM testnet node
is required for the final VM mint.

Use `--stage-only` whenever SWM staging is the intended boundary:

```powershell
cargo run -- bundle-publish --bundle .\bundle.json --trust .\trust.json `
  --context-graph "cg:evidence" --stage-only
```

For DKG async publishing, use `--publish-async`; the command starts
`vm/publish-async`, extracts the job id and polls `/api/publisher/job` until the
job reaches `finalized` (or fails):

```powershell
cargo run -- bundle-publish --bundle .\bundle.json --trust .\trust.json `
  --context-graph "cg:evidence" --publish-async `
  --poll-interval-secs 2 --wait-timeout-secs 300
```

A failed status or malformed response stops the sequence and reports the
failing route.

## What is signed

The canonical encoding is a deterministic, length-prefixed binary envelope:

```text
"DKG-PQC-SEAL-V1\0"
type, version, domain, profile, keyId, authorAddress, chainId,
kav10Address, contextGraphId, kaName, reservedKaId, schemeVersion,
merkleRoot (32 bytes), eip712Digest (32 bytes), created, expires,
nonce, publicKey
```

The signature itself is excluded. ML-DSA-65 uses the FIPS 204 context string
`DKG-PQC-SEAL-V1`. The canonical bytes can be inspected with:

```powershell
cargo run -- canonical --proof .\proof.json
```

## Key files

Key files use Argon2id (64 MiB, 3 iterations, 1 lane) and AES-256-GCM. The header
(including profile and public key) is authenticated as AAD. The passphrase is read
from `DKG_PQC_PASSPHRASE`; it is never printed or logged. The key file is not a
hardware-backed key; production deployments should use an HSM or OS key store
where available.

## Trust model

The attestation is only as meaningful as the key binding. `TrustStore` records:

```json
{
  "version": 1,
  "keys": [
    {
      "authorAddress": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "keyId": "sha256:<64 hex>",
      "profile": "ml-dsa-65",
      "publicKey": "<base64url-no-pad>",
      "validFrom": "2026-01-01T00:00:00Z",
      "validUntil": "2030-01-01T00:00:00Z",
      "revoked": false,
      "label": "Umanitek evidence signer"
    }
  ]
}
```

Without a trust store, a valid signature proves possession of a key, not DKG
authorship. A later integration should publish this binding as a DKG Knowledge
Asset or a transparency-log entry signed by the DKG author wallet.

## DKG integration sequence

```text
create -> write -> finalize
                       |
                       +--> merkleRoot + eip712Digest
                       |
                       +--> pqc-dkg-signer sign
                       |
                       +--> share -> publish
                       |
                       +--> companion proof KA / evidence bundle
```

Do **not** add the proof to the data graph after `finalize`: that changes the
Merkle root and makes the DKG seal stale. The proof is detached by design.

## Profiles

- `ml-dsa-65` (default): 1952-byte public key, 3309-byte signature.
- `slh-dsa-128s` (optional, `--features slh-dsa-128s`): 32-byte public key,
  7856-byte signature. Signing is intentionally slow; use it for rare evidence
  bundles, not high-volume content fingerprints.

SLH-DSA-128s is NIST category 1. ML-DSA-65 is category 3. The DKG Merkle root is
SHA-256, so the overall content commitment is 128-bit collision resistance; do
not claim 192-bit content integrity solely because ML-DSA-65 is used.

## Scope and non-goals

- No generic JSON-LD canonicalization. DKG's n-quads Merkle root is the source
  of truth.
- No on-chain ML-DSA verification. The PQC proof is verified off-chain; the
  DKG on-chain commitment covers the content and the PQC public key.
- No wallet private keys. The existing DKG EIP-712 attestation is untouched.
- No claim of FIPS 140-3 module validation. The crates implement FIPS 204/205
  algorithms; they are not a validated cryptographic module.

## Tests

```powershell
cargo test
cargo test --features slh-dsa-128s   # slow; exercises the SLH-DSA profile
```

The test suite covers happy path, tampered Merkle root/digest/metadata, profile
tamper, key substitution, wrong author, expiry, revoked key, missing trust store,
encrypted key round-trip, wrong passphrase, key-file tamper, canonical-byte
stability, trust-store upsert/revoke, evidence-bundle round-trip/tamper,
companion DKG quad generation, mock DKG lifecycle publishing, async publisher
job polling and oversized/invalid inputs.
