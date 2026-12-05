# pqc-dkg-signer

Standalone Rust project for **DKG-native post-quantum seal attestations**.

This is deliberately not a generic "sign some JSON-LD" library. OriginTrail DKG V10
already commits a Knowledge Asset through:

- a canonical n-quads Merkle root (`merkleRoot`), and
- an EIP-712 author attestation (`eip712Digest`).

`pqc-dkg-signer` adds a detached ML-DSA-65 (FIPS 204) co-signature over that DKG
digest and its context. The existing secp256k1 EIP-712 attestation remains the
classical identity; the PQC key is bound to the DKG author by a wallet-signed
`DkgPqcKeyBinding` Knowledge Asset. The local trust store is a cache of those
bindings, not the root of trust.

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

# 2. Build a wallet-signed key binding for the DKG author
cargo run -- key-binding-create --key .\dev-key.bin `
  --author 0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --chain-id 8453 `
  --valid-from 2026-01-01T00:00:00Z --valid-until 2030-01-01T00:00:00Z `
  --out .\binding.json --typed-data .\binding-typed-data.json
# Sign binding-typed-data.json with the author wallet (eth_signTypedData_v4),
# then attach and verify the 65-byte signature:
cargo run -- key-binding-sign --binding .\binding.json `
  --signature 0x<65-byte-wallet-signature> --out .\binding-signed.json
cargo run -- key-binding-trust --binding .\binding-signed.json `
  --trust .\trust.json --label "Umanitek evidence signer"

# 3. Sign a DKG finalize response
cargo run -- sign --seal .\examples\seal.json --key .\dev-key.bin --out .\proof.json

# 4. Verify against the expected DKG seal and the trust store
cargo run -- verify --proof .\proof.json --seal .\examples\seal.json --trust .\trust.json

# 5. Package a companion evidence bundle with the wallet binding embedded
cargo run -- bundle-create --seal .\examples\seal.json --proof .\proof.json `
  --trust .\trust.json --key-binding .\binding-signed.json `
  --ual "did:dkg:test/1" --out .\bundle.json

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

`trust-add` remains available for purely local experiments, but it does not
prove that the DKG author approved the PQC key. Use the wallet-signed binding
below for anything that may become evidence.

## Wallet-signed key binding

A `DkgPqcKeyBinding` is the authoritative link between a DKG author address and
an ML-DSA/SLH-DSA public key. The author's Ethereum wallet signs an EIP-712
payload with:

```text
domain:  name="DKG PQC Key Registry", version="1",
         chainId=<chain>, verifyingContract=0x0000000000000000000000000000000000000000
type:    PqcKeyBinding(address author,string keyId,string profile,
                       bytes publicKey,string validFrom,string validUntil,
                       string revocationUri,string created)
```

The domain is intentionally different from DKG's Knowledge Asset attestation
domain, so a key-binding signature cannot be replayed as a DKG author
attestation. `key-binding-create` prints the exact EIP-712 typed data that
MetaMask/`eth_signTypedData_v4` expects; `key-binding-sign` accepts only a
65-byte `r || s || v` signature that recovers to the claimed author and rejects
non-canonical high-S signatures.

```powershell
# Build the unsigned template + wallet typed data
cargo run -- key-binding-create --key .\dev-key.bin --author 0x... --chain-id 8453 `
  --valid-from 2026-01-01T00:00:00Z --valid-until 2030-01-01T00:00:00Z `
  --out .\binding.json --typed-data .\binding-typed-data.json

# Attach the wallet signature and verify it
cargo run -- key-binding-sign --binding .\binding.json `
  --signature 0x<65-byte-signature> --out .\binding-signed.json

# Verify, import into the local trust cache, and inspect the DKG quads
cargo run -- key-binding-verify --binding .\binding-signed.json
cargo run -- key-binding-trust --binding .\binding-signed.json --trust .\trust.json
cargo run -- key-binding-quads --binding .\binding-signed.json

# Publish the binding as its own companion KA (same proxy lifecycle as bundles)
cargo run -- key-binding-publish --binding .\binding-signed.json `
  --context-graph "cg:evidence" --stage-only
```

DKG finalize only accepts an author that is a local agent on the publishing
node. If the wallet that signed the binding is not a local agent, pass
`--ka-author <local-agent-address>`; the KA author is transport, while the
wallet signature in the artifact remains the authoritative binding. The same
option exists on `key-binding-revoke-publish`.

Reverting a key uses a second wallet-signed artifact, effective from
`revokedAt`:

```powershell
cargo run -- key-binding-revoke-create --author 0x... --key-id sha256:... `
  --chain-id 8453 --reason "rotation" --out .\revocation.json `
  --typed-data .\revocation-typed-data.json
cargo run -- key-binding-revoke-sign --revocation .\revocation.json `
  --signature 0x<65-byte-signature> --out .\revocation-signed.json
cargo run -- key-binding-revoke-verify --revocation .\revocation-signed.json
cargo run -- key-binding-revoke-trust --revocation .\revocation-signed.json --trust .\trust.json
cargo run -- key-binding-revoke-publish --revocation .\revocation-signed.json `
  --context-graph "cg:evidence" --stage-only
```

Key rotation creates both artifacts in one step:

```powershell
cargo run -- key-binding-rotate-plan --old-binding .\binding-signed.json `
  --new-key .\new-key.bin --valid-from 2026-06-01T00:00:00Z `
  --valid-until 2031-06-01T00:00:00Z --revoked-at 2026-06-01T00:00:00Z `
  --reason "scheduled rotation" --out-dir .\rotation
```

The plan writes `binding-new.json` + typed data and `revocation-old.json` +
typed data. Sign both in the author wallet, attach each signature with
`key-binding-sign` / `key-binding-revoke-sign`, then apply atomically to the
trust cache:

```powershell
cargo run -- key-binding-rotate-apply `
  --old-revocation .\rotation\revocation-old-signed.json `
  --new-binding .\rotation\binding-new-signed.json --trust .\trust.json
```

`key-binding-rotate-apply` verifies both wallet signatures and requires the same
author and chain, different key IDs, and a revocation of the old key before it
upserts the new binding. Publish both artifacts with the existing binding and
revocation publish commands.

The same artifact can be fetched back from DKG shared memory instead of a local
file. The fetch verifies the wallet signature and key ID before returning it:

```powershell
cargo run -- key-binding-fetch --key-id sha256:... `
  --context-graph "cg:evidence" --proxy http://127.0.0.1:8900 `
  --out .\binding-from-dkg.json
cargo run -- key-binding-revoke-fetch --key-id sha256:... `
  --context-graph "cg:evidence" --proxy http://127.0.0.1:8900
```

`bundle-verify-online` verifies the bundle offline-equivalent checks plus the
DKG-stored binding, and fails if the embedded binding differs or if a signed
revocation took effect before the proof was created:

```powershell
cargo run -- bundle-verify-online --bundle .\bundle.json `
  --context-graph "cg:evidence" --proxy http://127.0.0.1:8900
```

This looks up the binding in the context graph's shared-memory layer. Add
`--verify-seal` to recompute the DKG V10 root and verify the author attestation
in the same run:

```powershell
cargo run -- bundle-verify-online --bundle .\bundle.json `
  --context-graph "cg:evidence" --proxy http://127.0.0.1:8900 `
  --verify-seal --author-r 0x<r> --author-vs 0x<vs>
```

`--author-r/--author-vs` skip the `_meta` fetch when the node is a replica;
`--private-root` is repeatable. The on-chain root/owner check remains a separate
command.

The live SWM path was exercised against a local DKG V10 node: an 8-quad binding
KA and a 6-quad revocation KA were published, fetched back by key ID, verified,
and `bundle-verify-online` passed with the fetched binding. A revocation dated
after the proof returned `revokedBeforeProof: false` and PASS, preserving
historical validity.

## Independent DKG verification

`dkg-verify` does not trust the seal it is given. It recomputes DKG V10's
structured Merkle root from the KA's quads and recovers the DKG author from the
compact EIP-712 signature stored in the `_meta` seal.

```powershell
# Print the AuthorAttestation typed data and digest for a finalize response
cargo run -- dkg-digest --seal .\seal.json --typed-data .\author-typed-data.json

# Offline: quads from wm/quads, an SWM export or a store dump
cargo run -- dkg-verify --seal .\seal.json --quads .\quads.json `
  --author-r 0x<32-byte-r> --author-vs 0x<32-byte-EIP-2098-vs>
```

V10 root construction, matching the node and the on-chain verifier:

```text
leaf       = keccak256("subject predicate object .")   // graph excluded
publicRoot = sort leaves bytewise -> dedupe -> duplicate last if odd
             -> keccak256(left || right) until one root
private    = empty ? keccak256("DKG_NO_PRIVATE_DATA_V10") : private tree root
root       = keccak256(publicRoot || privateDataHash)
```

The author attestation is:

```text
domain: KnowledgeAssetsLifecycle / 3.0.0 / chainId / KAv10 address
type:   AuthorAttestation(bytes32 merkleRoot, address authorAddress,
                          uint8 schemeVersion, uint256 reservedKaId)
sig:    compact (r, vs), vs is EIP-2098 (top bit of s carries parity)
```

The seal's `kav10Address` is the `KnowledgeAssetsLifecycle` (KAv10) contract
used in the EIP-712 domain, not the `DKGKnowledgeAssets` ERC-721 used for
`getMerkleRoots`/`ownerOf`. On Base Sepolia testnet these are
`0x835F921A...B8c3` and `0x2b2e1bcb...6fa0`; mixing them changes the digest.

`dkg-verify-online` resolves the KA's `assertionGraph` from the DKG metadata
endpoint, fetches the assertion quads, and reads `authorAttestationR/VS` from the
`_meta` seal:

```powershell
cargo run -- dkg-verify-online --seal .\seal.json `
  --context-graph "cg:evidence" --proxy http://127.0.0.1:8900
```

If `--author-r/--author-vs` are supplied, the `_meta` fetch is skipped; quads are
still fetched. The online path needs a node whose context-graph read authority
and chain metadata are healthy. A local mock-chain node can return
`CONTEXT_GRAPH_READ_AUTHORITY_UNAVAILABLE` after a restart until the context
graph is re-registered; the offline path remains available.

For a direct local testnet node, bypass the proxy with a bearer token from the
node's `auth.token` file (the token is never printed):

```powershell
$env:DKG_BEARER_TOKEN = (Get-Content .\auth.token |
  Where-Object { $_ -notmatch '^\s*#' -and $_.Trim() } | Select-Object -Last 1)
cargo run -- dkg-verify-online --seal .\seal.json `
  --context-graph "<cg>" --proxy http://127.0.0.1:19201
```

`bundle-verify-online` accepts the same `--dkg-token`/`DKG_BEARER_TOKEN`.

A synced replica may hold the anchored VM quads without replicating the
publisher's `_meta` seal or KA lifecycle metadata. Supply `--author-r/--author-vs`
from the publisher (or another authoritative source); when the metadata endpoint
returns no KA record, the verifier derives the V10
`_verifiable_memory/{author}/{number}` graph from the seal fields. The
recomputed Merkle root makes that fallback self-verifying.

This was validated across two local DKG V10 nodes: node2 synced both live Base
Sepolia KAs and independently recomputed root
`0x0a4a2551...926a1e`, digest `0xf064d0d4...04f094`, and the expected author.

The reverse direction was also validated: node2 published its own KA
(`did:dkg:base:84532/0x54921f.../0`, tx `0xdb75afeb...`, root
`0x4507f394...afa4`), node1 synced its VM graph, and node1 verified the seal
from node2's author signature. Node2's bundle, printable report, signed pack
and FreeTSA RFC 3161 timestamp passed the same checks as the first author.

Live validation on a local DKG V10 node: the 8-quad wallet-binding KA
`pqc-keybinding-live-1` produced finalize root
`0x572e88143e9b162768fb72d49c06551c2860db3d7cff2d75813a53efe694cdad`.
Recomputing from its stored SWM quads matched that root, the computed
`eip712Digest` matched `0xd548b47a...`, and the compact seal signature recovered
the node author `0x328a9eea0369c8f0f6e7a82c3aaa84d22031de4f`.

### On-chain cross-check

`dkg-verify-onchain` reads live `DKGKnowledgeAssets` state over EVM JSON-RPC. It
checks `eth_chainId`, the latest `merkleRoot` in the `(publisher, merkleRoot,
timestamp)` array returned by `getMerkleRoots(kaId)`, and the ERC-721
`ownerOf(kaId)`:

```powershell
cargo run -- dkg-verify-onchain --seal .\seal.json `
  --rpc-url https://sepolia.base.org `
  --storage-contract 0x<DKGKnowledgeAssets> `
  --expected-owner 0x<expected-nft-owner> `
  --check-created-event --event-from-block 0x<deployment-block>
```

`kaId` is the packed `reservedKaId` from the seal. `--expected-owner` defaults to
the seal author. `--check-created-event` replays `KnowledgeAssetCreated` logs in
200-block chunks via `eth_getLogs`, filters by indexed `kaId` + author, decodes
the event's `bytes32 merkleRoot` from the ABI head, and compares that mint root
to the seal. `--event-from-block` must be a concrete block number (decimal or
`0x` hex); use the contract deployment block to keep the scan bounded.

The command is covered by mock JSON-RPC tests and has been run live against
Base Sepolia (`DKGKnowledgeAssets` `0x2b2e1bcb...`, chain `84532`): root, owner
and `KnowledgeAssetCreated` all matched for two published KAs.

Current limits: private subtrees must be supplied with `--private-root`; the
verifier expects DKG-canonical N-Triples terms (the node's own store output) and
does not reimplement the full XSD value-space canonicalizer. Public RPCs may cap
`eth_getLogs`; the client chunks at 200 blocks and stops after 1,000 chunks.

## Companion evidence bundle

`EvidenceBundle` is the presentation artifact for the companion proof Knowledge
Asset. It contains:

- the expected DKG seal (`merkleRoot`, `eip712Digest`, author, chain, contract,
  context graph, `reservedKaId`, `schemeVersion`);
- the detached `PqcSealAttestation`;
- an optional embedded `PqcKeyBinding` with the author wallet signature;
- a data reference (optional UAL, KA name, root, author);
- an optional trust snapshot with public-key, key-binding, revocation and
  trust-store hashes;
- optional notes.

The bundle is not a second signature over itself. Its authority comes from the
DKG seal plus the detached PQC proof and the wallet-signed key binding;
`bundle verify` checks that the data reference, embedded binding and trust
snapshot all match the signed material. A tampered bundle, proof, root, binding
or trust snapshot fails verification.

## Printable evidence report

`bundle-report` renders a self-contained HTML page with the verdict, all hashes,
the embedded wallet binding, verification checks and the raw bundle JSON. It has
no JavaScript and all dynamic values are HTML-escaped.

```powershell
cargo run -- bundle-report --bundle .\bundle.json --trust .\trust.json `
  --out .\evidence-report.html
```

The page prints cleanly to PDF from a browser; the raw JSON block is hidden in
print media. Invalid bundles still produce a report with a `FAIL` verdict and
the error list, and the command exits `2`.

## Portable evidence pack

`bundle-pack` writes an archival directory with the authoritative JSON
artifacts, the printable report and a SHA-256 manifest:

```powershell
cargo run -- bundle-pack --bundle .\bundle.json --trust .\trust.json `
  --tsr .\bundle.tsr --key .\keys\author-2026.bin --out-dir .\evidence-pack
```

The pack contains the exact input `bundle.json` bytes, `seal.json`,
`proof.json`, `key-binding.json` (when embedded), `trust-store.json` (when
supplied), `timestamp.tsr` + `timestamp.json` (when `--tsr` is supplied),
`evidence-report.html`, `README.txt`, `manifest.json` and, when `--key` is
supplied, `manifest.sig.json`. The manifest records the canonical bundle hash,
the raw `bundle.json` SHA-256, the verification verdict, the timestamp summary
and every file hash.

`--key` signs the exact manifest bytes with the author's PQC key (passphrase from
`DKG_PQC_PASSPHRASE`). The key must match the bundle proof key ID. The detached
signature is written to `manifest.sig.json` and is not itself listed in the
manifest; it signs the manifest. Without `--key`, the manifest remains an
integrity aid, not a signature.

When `--tsr` is supplied, the pack verifies the timestamp against the exact
`bundle.json` bytes before writing anything: the TSA must be granted, the
message imprint and nonce must match, and the metadata hashes must match the
reply. `--timestamp-meta` defaults to `<tsr>.json`.

An invalid bundle still produces a pack with a `FAIL` verdict and exits `2`;
an invalid timestamp or a signing key that does not match the proof aborts the
pack. Use `--force` to overwrite an existing pack.

Recipients verify the whole pack against its manifest, the embedded bundle and
the optional timestamp:

```powershell
cargo run -- bundle-pack-verify --dir .\evidence-pack --trust .\trust.json `
  --require-manifest-signature
```

The command rejects unsafe manifest paths, symlinks, duplicate names, size or
SHA-256 mismatches, a canonical bundle hash mismatch, an invalid bundle
proof/binding and a timestamp that no longer covers `bundle.json`. When
`manifest.sig.json` exists, it verifies the PQC signature and requires the
signing key ID, profile and public key to match the bundle proof. With
`--require-manifest-signature`, a missing signature fails the pack. It exits `2`
on failure. Pass `--allow-unbound` only for integrity-only checks and `--json`
for machine output. Without a manifest signature, an attacker who can rewrite
every file can make the manifest consistent; the bundle proof, wallet binding
and timestamp token remain authoritative.

## RFC 3161 timestamps

`bundle-timestamp` requests a standard RFC 3161 timestamp token over the exact
bundle file bytes and stores the raw DER reply plus metadata:

```powershell
cargo run -- bundle-timestamp --bundle .\bundle.json `
  --tsa-url https://tsa.example.com --out .\bundle.tsr
```

The default metadata path is `<out>.json`. The metadata records the SHA-256
message imprint, nonce, TSA URL, status, token hash, token policy, serial
number and `genTime`.

`bundle-timestamp-verify` re-reads the bundle and `.tsr`, recomputes the
imprint, checks the nonce, and cross-checks the metadata hashes:

```powershell
cargo run -- bundle-timestamp-verify --bundle .\bundle.json `
  --tsr .\bundle.tsr --meta .\bundle.tsr.json `
  --tsa-ca .\tsa-ca.pem
```

Security properties and limits:

- The TSA must grant the request and return a token that covers the exact
  bundle bytes and the request nonce. Otherwise the command fails.
- Plaintext TSA URLs are rejected except for `127.0.0.1`, `::1` and
  `localhost` test servers. Remote TSAs must use HTTPS.
- The client does not attach the DKG proxy mTLS identity to TSA traffic.
- TSA redirects are not followed, TSA URLs with embedded credentials are
  rejected, and replies are capped at 4 MiB while streaming.
- Without `--tsa-ca`, the CMS token signature and TSA certificate chain are
  **not** verified; the command checks the granted status, message imprint,
  nonce and metadata hashes.
- With `--tsa-ca <pem>`, the command runs `openssl ts -verify` and fails if
  the token signature or TSA chain is invalid. Use `--openssl-bin` when
  OpenSSL is not on `PATH`. The raw `.tsr` can also be verified later with
  `openssl ts -verify -in bundle.tsr -data bundle.json -CAfile <tsa-ca.pem>`.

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

For an mTLS-enabled proxy, use an `https://` proxy URL and provide the private
CA and combined client certificate+key PEM:

```powershell
$env:DKG_PQC_PROXY_CA = ".\certs\proxy-ca.pem"
$env:DKG_PQC_PROXY_IDENTITY = ".\certs\agent-client.pem"  # cert + key in one PEM
cargo run -- bundle-publish --bundle .\bundle.json --trust .\trust.json `
  --context-graph "cg:evidence" --proxy https://127.0.0.1:9443
```

The same variables apply to `key-binding-publish`, `key-binding-fetch`,
`bundle-verify-online` and `dkg-verify-online`. A missing or malformed PEM file
fails closed before the request is sent.

HTTPS support uses the aws-lc-rs rustls provider so `X25519MLKEM768` is offered.
On Windows, installing NASM and adding it to `PATH` is required for a clean
aws-lc-rs build (the proxy has the same build requirement).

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
from `DKG_PQC_PASSPHRASE`; it is never printed or logged. On Unix the key file is
created with mode `0600`; on Windows it inherits the directory ACL, so keep it
in a user-protected directory. Key files larger than 1 MiB are rejected before
decryption. The key file is not a hardware-backed key; production deployments
should use an HSM, DPAPI/CNG or another OS key store where available. The only
unsafe code in the crate is the Windows DPAPI FFI module; the rest remains under
`#![deny(unsafe_code)]`.

Rotate the passphrase without changing the key or its key ID:

```powershell
$env:DKG_PQC_PASSPHRASE = "<current>"
$env:DKG_PQC_NEW_PASSPHRASE = "<new>"
cargo run -- key-rekey --key .\keys\author-2026.bin `
  --out .\keys\author-2026-rekeyed.bin
```

`key-rekey` refuses the same source and destination, an empty or unchanged
passphrase, a wrong old passphrase, or an existing destination without
`--force`. It reloads the new file with the new passphrase and checks that the
key ID is preserved. The old file is left untouched; remove it only after
verifying the new one.

### Windows DPAPI protection

On Windows, the private key can be protected by the current user's DPAPI instead
of a passphrase:

```powershell
# Convert an existing passphrase key to a DPAPI-protected key.
$env:DKG_PQC_PASSPHRASE = "<current>"
cargo run -- key-protect --key .\keys\author-2026.bin `
  --out .\keys\author-2026.dpapi

# Sign without a passphrase; the OS user context unlocks the key.
cargo run -- sign --seal .\seal.json --key .\keys\author-2026.dpapi `
  --out .\proof.json

# Export back to a passphrase-encrypted file when moving machines.
$env:DKG_PQC_NEW_PASSPHRASE = "<new>"
cargo run -- key-unprotect --key .\keys\author-2026.dpapi `
  --out .\keys\author-2026-exported.bin
```

`key-protect` stores an authenticated outer header plus a DPAPI blob; the public
header remains readable for `key-id`. The inner plaintext repeats the profile and
public key, so header substitution fails closed. DPAPI is user-scoped at-rest
protection, not an HSM: any process running as the same user can ask the OS to
decrypt the blob. Non-Windows builds reject DPAPI commands explicitly.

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
      "label": "Umanitek evidence signer",
      "bindingSha256": "sha256:<hash of the signed binding JSON>",
      "bindingEip712Digest": "0x<digest signed by the author wallet>",
      "revokedAt": "2028-01-01T00:00:00Z",
      "revocationSha256": "sha256:<hash of the signed revocation JSON>"
    }
  ]
}
```

Without a binding, a valid PQC signature proves possession of a key, not DKG
authorship. Entries imported from `key-binding-trust` carry the hash and EIP-712
digest of the wallet-signed artifact; `bundle-create` refuses to attach a
different binding. A signed revocation is effective from `revokedAt`; proofs
created before that instant remain historically valid under `covers_at`, while
current-state checks (`is_active`, `bundle-verify`) treat the key as revoked.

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

`tests/acvp_ml_dsa.rs` runs filtered NIST ACVP ML-DSA-65 vectors from
`usnistgov/ACVP-Server`: key generation from seed, deterministic and randomized
external/pure signatures, and positive+negative signature verification. The
fixture provenance and filter are documented in `tests/fixtures/README.md`.

`tests/cross_impl_mldsa.rs` interoperates with the independent RustCrypto
`ml-dsa` crate: identical key generation from the same seed, fips204 signatures
verified by RustCrypto, and RustCrypto signatures verified by fips204 under the
DKG context string.

`tests/cross_impl_pqclean.rs` does the same against the PQClean C implementation
via `pqcrypto-mldsa`: PQClean signatures verify in fips204 and fips204
signatures verify in PQClean, including tamper rejection.

`fuzz/` contains cargo-fuzz targets for proof JSON, evidence bundles, Merkle
terms, key bindings/revocations and RFC 3161 timestamp replies. See
`fuzz/README.md` for the nightly `cargo +nightly fuzz run ...` commands.

With `--features slh-dsa-128s`, `tests/acvp_slh_dsa.rs` runs NIST ACVP
SLH-DSA-SHA2-128s key-generation and signature-verification vectors (including
malformed signatures). Signing vectors are skipped because 128s signing is
intentionally slow.

The test suite covers happy path, tampered Merkle root/digest/metadata, profile
tamper, key substitution, wrong author, expiry, revoked key, missing trust store,
encrypted key round-trip, wrong passphrase, key-file tamper, passphrase rekey
with key-ID preservation, Windows DPAPI protect/unprotect and signing,
canonical-byte
stability, trust-store upsert/revoke, evidence-bundle round-trip/tamper,
wallet-signed EIP-712 bindings (including a digest vector generated with
ethers v6), binding tamper/author mismatch, signed revocation, DKG binding and
revocation lookup, V10 Merkle root vectors plus order/duplicate invariance,
uint256 boundary encoding, AuthorAttestation digest and compact signature
recovery, SWM quad and `_meta` seal fetch with checksummed author casing,
direct DKG bearer auth without proxy-token leakage, VM assertion-graph fallback
when a replica has no KA metadata, on-chain root/owner over a
multi-root `(publisher, root, timestamp)[]` stack, `KnowledgeAssetCreated`
event replay with 200-block `eth_getLogs` chunking against a mock JSON-RPC
server, live Base
Sepolia mint/root/owner/created-event verification for two KAs, live DKG root
and EIP-712 author recovery, companion
DKG quad generation, printable evidence report rendering and HTML escaping,
portable evidence pack manifests, raw bundle file hashes and timestamp binding,
pack-wide hash/path verification with tamper rejection, detached PQC manifest
signatures and key-ID binding, RFC 3161 request DER,
granted/rejected reply parsing, imprint and nonce binding,
a loopback TSA HTTP round-trip, real OpenSSL `ts` request/token interoperability
(skipped when `openssl` is absent), NIST ACVP ML-DSA-65 keyGen/sigGen/sigVer
vectors, RustCrypto and PQClean cross-implementation interop, an HTTPS/mTLS
proxy client handshake over X25519MLKEM768, mock DKG lifecycle publishing, async
publisher job polling and oversized/invalid inputs.
