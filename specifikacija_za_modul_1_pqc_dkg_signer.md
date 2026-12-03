# SPEC: `pqc-dkg-signer` — Hibridni PQC omotač za OriginTrail Knowledge Assets

## 1. Svrha modula
Biblioteka (Rust crate + opcione WASM/CLI komande) koja omogućava potpisivanje i nezavisnu verifikaciju JSON-LD *Knowledge Assets* zapisa pre slanja na OriginTrail DKG. Time se autentičnost sadržaja odvaja od bezbednosti blokčejn novčanika na eliptičkim krivama.

## 2. Tehnički stek
* **Jezik:** Rust (Edition 2021)
* **Kriptografija:**
  * `fips204` (za `ML-DSA-65` — standardni operativni potpisi)
  * `slh-dsa` (za `SLH-DSA-SHA2-128s` — dugovečni forenzički potpisi zasnovani samo na heševima)
  * `ed25519-dalek` (za klasični deo hibridnog potpisa)
  * `sha2` (`SHA-256` za kanonski heš)
  * `zeroize` (čišćenje privatnih ključeva iz memorije)
* **Serijalizacija:** `serde`, `serde_json`, `base64`

## 3. Podržani profili potpisivanja (`CryptoProfile`)
1. `HybridMlDsa65`: `Ed25519` + `ML-DSA-65` (preporučeni default za DKG zapise).
2. `HybridSlhDsa128s`: `Ed25519` + `SLH-DSA-SHA2-128s` (za pravne/forenzičke dokaze koji moraju trajati decenijama).
3. `PureMlDsa65` / `PureSlhDsa128s`: Čisti PQC režim.

## 4. Format JSON-LD dokaza (Schema)
Prilikom potpisivanja, biblioteka kanonizuje ulazni JSON objekat (determinističko sortiranje ključeva po RFC 8785 / JCS), računa `SHA-256` heš, potpisuje ga i dodaje `pqcProof` objekat bez menjanja postojećih DKG polja:

```json
{
  "@context": "https://schema.org",
  "@type": "CreativeWork",
  "name": "Example Knowledge Asset",
  "pqcProof": {
    "type": "HybridPqcProof2026",
    "profile": "HybridMlDsa65",
    "canonicalization": "JCS-RFC8785",
    "hashAlgorithm": "SHA-256",
    "payloadHash": "<hex-sha256-of-canonical-json-without-pqcProof>",
    "created": "2026-12-03T10:00:00Z",
    "verificationMethod": {
      "classicalPublicKey": "<base64-ed25519-pub>",
      "pqcPublicKey": "<base64-mldsa65-or-slhdsa-pub>"
    },
    "signatures": {
      "classical": "<base64-ed25519-sig>",
      "pqc": "<base64-pqc-sig>"
    }
  }
}
```

## 5. Javni API koji agent treba da implementira
```rust
pub struct HybridKeypair { /* zeroize on drop */ }

pub fn generate_keypair(profile: CryptoProfile) -> Result<HybridKeypair, SignerError>;

pub fn sign_knowledge_asset(
    asset_json: &serde_json::Value,
    keypair: &HybridKeypair,
) -> Result<serde_json::Value, SignerError>;

pub struct VerificationReport {
    pub is_valid: bool,
    pub profile: CryptoProfile,
    pub classical_valid: bool,
    pub pqc_valid: bool,
    pub payload_hash_matches: bool,
    pub errors: Vec<String>,
}

pub fn verify_knowledge_asset(
    signed_asset: &serde_json::Value,
) -> VerificationReport;
```

## 6. Bezbednosni zahtevi i testovi
* **Striktno `AND` pravilo:** `VerificationReport.is_valid` sme biti `true` **isključivo** ako su `payload_hash_matches == true`, `classical_valid == true` (za hibridne profile) **i** `pqc_valid == true`.
* **Ograničenje veličine:** Odbiti ulazne fajlove veće od 10 MB da bi se sprečio DoS pri kanonizaciji.
* **Obavezni testovi (`tests/security_tests.rs`):**
  1. `test_sign_and_verify_ml_dsa_65`
  2. `test_sign_and_verify_slh_dsa_128s`
  3. `test_tampered_payload_fails` (izmena jednog karaktera u JSON-u)
  4. `test_downgrade_missing_pqc_sig_fails` (validan Ed25519, obrisan PQC potpis -> mora vratiti `is_valid: false`)
  5. `test_corrupted_pqc_sig_fails` (validan Ed25519, izmenjen 1 bajt u PQC potpisu -> mora vratiti `is_valid: false`)