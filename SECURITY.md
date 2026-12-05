# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | yes |

## Reporting a vulnerability

Use the repository's **Security → Report a vulnerability** flow (GitHub private
security advisory). Do not open a public issue for an exploitable bug.

Include:

- affected command and version/commit;
- the exact input files, with all secrets redacted;
- expected vs observed result;
- whether the issue affects signature verification, key binding, trust-store
  import, DKG publishing or the on-chain reader.

## Security properties

- PQC signatures are ML-DSA-65 (FIPS 204) by default; SLH-DSA-128s is optional.
- The signed envelope covers the DKG `merkleRoot`, `eip712Digest`, author,
  chain, KAv10 address, context graph, KA name, `reservedKaId`, scheme version,
  profile, key id, public key, timestamps and nonce.
- Verification is fail-closed: a missing binding, revoked key, expired proof,
  digest mismatch or malformed input is never "probably valid".
- `bundle-pack --key` can sign the exact manifest bytes with the author's PQC
  key; `bundle-pack-verify` requires the manifest signing key to match the
  bundle proof when a signature is present.
- Wallet bindings use a dedicated EIP-712 domain; the digest is locked to an
  ethers v6 test vector. Compact author signatures use EIP-2098 `(r, vs)`.
- DKG verification recomputes the V10 structured Merkle root and recovers the
  author from the `_meta` seal instead of trusting the supplied seal.
- Key files use Argon2id + AES-256-GCM; the key-file passphrase is read from the
  environment and is never printed. Files above 1 MiB are rejected before
  decryption. `key-rekey` rotates the passphrase without changing the key ID and
  verifies the new file before returning.
- On Windows, `key-protect` can replace the passphrase with current-user DPAPI
  protection; `sign` and `bundle-pack` detect the format and need no passphrase.
  DPAPI is OS-user-scoped at-rest protection, not an HSM. The DPAPI FFI is the
  only `unsafe` module; the rest of the crate denies unsafe code.

## Known limitations

- This is not a FIPS 140-3 validated cryptographic module.
- The encrypted key file is not an HSM. Windows DPAPI adds user-scoped at-rest
  protection, but any process running as the same user can decrypt it.
- The local trust store is a cache, not the root of trust; import bindings with
  `key-binding-trust` and keep `bindingSha256` pinned.
- `dkg-verify-online` needs a healthy DKG context-graph read authority. A mock
  chain node can return `CONTEXT_GRAPH_READ_AUTHORITY_UNAVAILABLE` after a
  restart.
- `dkg-verify-onchain` is covered by a mock JSON-RPC test, not yet by a funded
  testnet deployment. A full `KnowledgeAssetCreated` event replay is not
  implemented.
- The verifier expects DKG-canonical N-Triples terms and does not reimplement
  the full XSD value-space canonicalizer for arbitrary input.
- `--allow-unbound` is integrity-only and must not be used for evidence.
- The RFC 3161 client checks the granted status, message imprint and nonce.
  With `--tsa-ca` it delegates full CMS token and TSA chain verification to
  `openssl ts -verify`; without it, those signatures are not checked.
- The proxy's `--allow-plaintext-upstream` mode is loopback development only.

## Response

Best effort for a research project: acknowledgement within 5 business days,
triage within 10, and a fix or mitigation plan when the report is reproducible.
Credit is given in the advisory unless the reporter asks otherwise.
