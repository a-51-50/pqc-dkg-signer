//! Independent DKG V10 verification.
//!
//! This module does not trust a seal supplied by the caller. It recomputes the
//! V10 structured Merkle root from the Knowledge Asset's n-quads and recovers
//! the DKG author from the compact EIP-712 `AuthorAttestation` signature stored
//! in the `_meta` seal.

use crate::binding::address_from_verifying_key;
use crate::error::{Result, SignerError};
use crate::types::{hex32_bytes, normalize_address, validate_decimal, validate_hex32};
use k256::ecdsa::{RecoveryId, Signature as EcdsaSignature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};

pub const AUTHOR_ATTESTATION_DOMAIN_NAME: &str = "KnowledgeAssetsLifecycle";
pub const AUTHOR_ATTESTATION_DOMAIN_VERSION: &str = "3.0.0";
pub const AUTHOR_SCHEME_VERSION_V1: u8 = 1;

const DOMAIN_TYPE: &str =
    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";
const AUTHOR_ATTESTATION_TYPE: &str = "AuthorAttestation(bytes32 merkleRoot,address authorAddress,uint8 schemeVersion,uint256 reservedKaId)";
const NO_PRIVATE_SENTINEL: &[u8] = b"DKG_NO_PRIVATE_DATA_V10";
const NO_PUBLIC_SENTINEL: &[u8] = b"DKG_NO_PUBLIC_DATA_V10";

/// The subject/predicate/object terms exactly as DKG stores them. Terms may be
/// bare IRIs or already formatted N-Triples terms; both are accepted.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DkgQuadTerms {
    pub subject: String,
    pub predicate: String,
    pub object: String,
}

/// The EIP-712 payload DKG uses for `AuthorAttestation`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DkgAuthorAttestation {
    pub merkle_root: String,
    pub author_address: String,
    pub scheme_version: u8,
    pub reserved_ka_id: String,
    pub chain_id: u64,
    pub kav10_address: String,
}

impl DkgAuthorAttestation {
    pub fn new(
        merkle_root: &str,
        author_address: &str,
        scheme_version: u8,
        reserved_ka_id: &str,
        chain_id: u64,
        kav10_address: &str,
    ) -> Result<Self> {
        let attestation = Self {
            merkle_root: merkle_root.to_string(),
            author_address: author_address.to_string(),
            scheme_version,
            reserved_ka_id: reserved_ka_id.to_string(),
            chain_id,
            kav10_address: kav10_address.to_string(),
        };
        attestation.normalize()
    }

    pub fn normalize(mut self) -> Result<Self> {
        self.merkle_root = crate::types::normalize_hex32(&self.merkle_root, "merkleRoot")?;
        self.author_address = normalize_address(&self.author_address, "authorAddress")?;
        self.kav10_address = normalize_address(&self.kav10_address, "kav10Address")?;
        self.reserved_ka_id =
            crate::types::normalize_decimal(&self.reserved_ka_id, "reservedKaId")?;
        if self.scheme_version == 0 {
            return Err(SignerError::InvalidDkgProof(
                "schemeVersion must be greater than zero".to_string(),
            ));
        }
        if self.chain_id == 0 {
            return Err(SignerError::InvalidDkgProof(
                "chainId must be greater than zero".to_string(),
            ));
        }
        Ok(self)
    }

    pub fn eip712_digest_bytes(&self) -> Result<[u8; 32]> {
        let domain = domain_separator(
            AUTHOR_ATTESTATION_DOMAIN_NAME,
            AUTHOR_ATTESTATION_DOMAIN_VERSION,
            self.chain_id,
            &self.kav10_address,
        )?;
        let merkle_root = hex32_bytes(&self.merkle_root, "merkleRoot")?;
        let struct_hash = keccak_concat(&[
            &keccak(AUTHOR_ATTESTATION_TYPE.as_bytes()),
            &merkle_root,
            &address_word(&self.author_address)?,
            &uint_word(self.scheme_version as u128),
            &decimal_word(&self.reserved_ka_id)?,
        ]);
        Ok(eip712_digest(domain, struct_hash))
    }

    pub fn eip712_digest(&self) -> Result<String> {
        Ok(format!("0x{}", hex::encode(self.eip712_digest_bytes()?)))
    }

    pub fn typed_data(&self) -> Result<Value> {
        Ok(json!({
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"},
                    {"name": "version", "type": "string"},
                    {"name": "chainId", "type": "uint256"},
                    {"name": "verifyingContract", "type": "address"}
                ],
                "AuthorAttestation": [
                    {"name": "merkleRoot", "type": "bytes32"},
                    {"name": "authorAddress", "type": "address"},
                    {"name": "schemeVersion", "type": "uint8"},
                    {"name": "reservedKaId", "type": "uint256"}
                ]
            },
            "primaryType": "AuthorAttestation",
            "domain": {
                "name": AUTHOR_ATTESTATION_DOMAIN_NAME,
                "version": AUTHOR_ATTESTATION_DOMAIN_VERSION,
                "chainId": self.chain_id,
                "verifyingContract": self.kav10_address
            },
            "message": {
                "merkleRoot": self.merkle_root,
                "authorAddress": self.author_address,
                "schemeVersion": self.scheme_version,
                "reservedKaId": self.reserved_ka_id
            }
        }))
    }

    /// Recovers the signer from DKG's compact `(r, vs)` signature. `vs` is
    /// EIP-2098: the top bit of `s` carries the recovery parity.
    pub fn recover_compact_signer(&self, r_hex: &str, vs_hex: &str) -> Result<String> {
        let r = fixed_32(r_hex, "authorAttestationR")?;
        let mut vs = fixed_32(vs_hex, "authorAttestationVS")?;
        let recovery_id = RecoveryId::from_byte(vs[0] >> 7)
            .ok_or_else(|| SignerError::InvalidDkgProof("invalid recovery parity".to_string()))?;
        vs[0] &= 0x7f;
        let mut signature_bytes = [0u8; 64];
        signature_bytes[..32].copy_from_slice(&r);
        signature_bytes[32..].copy_from_slice(&vs);
        let signature = EcdsaSignature::from_slice(&signature_bytes)
            .map_err(|error| SignerError::InvalidDkgProof(format!("author signature: {error}")))?;
        if signature.normalize_s() != signature {
            return Err(SignerError::InvalidDkgProof(
                "author signature has a non-canonical high S value".to_string(),
            ));
        }
        let digest = self.eip712_digest_bytes()?;
        let verifying_key = VerifyingKey::recover_from_prehash(&digest, &signature, recovery_id)
            .map_err(|error| {
                SignerError::InvalidDkgProof(format!("author signature recovery: {error}"))
            })?;
        let recovered = address_from_verifying_key(&verifying_key)?;
        if !recovered.eq_ignore_ascii_case(&self.author_address) {
            return Err(SignerError::InvalidDkgProof(format!(
                "author signature recovers {recovered}, seal says {}",
                self.author_address
            )));
        }
        Ok(recovered)
    }
}

/// Computes the V10 leaf hash for one triple: `keccak256("s p o .")` with the
/// graph excluded and the object term normalized to N-Triples form.
pub fn triple_leaf_v10(quad: &DkgQuadTerms) -> [u8; 32] {
    let line = format!(
        "{} {} {} .",
        format_term(&quad.subject),
        format_term(&quad.predicate),
        format_term(&quad.object)
    );
    keccak(line.as_bytes())
}

/// V10 public subtree: sort leaves bytewise, deduplicate, duplicate the last
/// leaf when odd, then pair-hash `keccak256(left || right)`.
pub fn public_merkle_root_v10(quads: &[DkgQuadTerms]) -> Result<[u8; 32]> {
    if quads.is_empty() {
        return Ok(keccak(NO_PUBLIC_SENTINEL));
    }
    let leaves = quads.iter().map(triple_leaf_v10).collect::<Vec<_>>();
    Ok(v10_tree_root(leaves))
}

/// DKG V10 structured KA root: `keccak256(publicRoot || privateDataHash)`,
/// where an empty private side is the protocol sentinel.
pub fn structured_merkle_root_v10(
    quads: &[DkgQuadTerms],
    private_roots: &[[u8; 32]],
) -> Result<[u8; 32]> {
    let public_root = public_merkle_root_v10(quads)?;
    let private_data_hash = if private_roots.is_empty() {
        keccak(NO_PRIVATE_SENTINEL)
    } else {
        v10_tree_root(private_roots.to_vec())
    };
    Ok(hash_pair(&public_root, &private_data_hash))
}

/// Recomputes the structured root and compares it to the expected DKG root.
pub fn verify_merkle_root_v10(
    quads: &[DkgQuadTerms],
    expected_root: &str,
    private_roots: &[[u8; 32]],
) -> Result<[u8; 32]> {
    validate_hex32(expected_root, "expectedMerkleRoot")?;
    let expected = hex32_bytes(expected_root, "expectedMerkleRoot")?;
    let computed = structured_merkle_root_v10(quads, private_roots)?;
    if computed != expected {
        return Err(SignerError::InvalidDkgProof(format!(
            "recomputed V10 Merkle root 0x{} does not match expected {}",
            hex::encode(computed),
            expected_root
        )));
    }
    Ok(computed)
}

fn v10_tree_root(mut leaves: Vec<[u8; 32]>) -> [u8; 32] {
    leaves.sort_unstable();
    leaves.dedup();
    if leaves.is_empty() {
        return [0u8; 32];
    }
    while leaves.len() > 1 {
        if !leaves.len().is_multiple_of(2) {
            let last = *leaves.last().expect("non-empty");
            leaves.push(last);
        }
        leaves = leaves
            .chunks_exact(2)
            .map(|pair| hash_pair(&pair[0], &pair[1]))
            .collect();
    }
    leaves[0]
}

fn hash_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buffer = [0u8; 64];
    buffer[..32].copy_from_slice(left);
    buffer[32..].copy_from_slice(right);
    keccak(&buffer)
}

fn format_term(term: &str) -> String {
    if term.starts_with('"') || term.starts_with("_:") || term.starts_with('<') {
        term.to_string()
    } else {
        format!("<{term}>")
    }
}

fn keccak(bytes: &[u8]) -> [u8; 32] {
    Keccak256::digest(bytes).into()
}

fn keccak_concat(parts: &[&[u8; 32]]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn domain_separator(
    name: &str,
    version: &str,
    chain_id: u64,
    verifying_contract: &str,
) -> Result<[u8; 32]> {
    Ok(keccak_concat(&[
        &keccak(DOMAIN_TYPE.as_bytes()),
        &keccak(name.as_bytes()),
        &keccak(version.as_bytes()),
        &uint_word(chain_id as u128),
        &address_word(verifying_contract)?,
    ]))
}

fn eip712_digest(domain: [u8; 32], struct_hash: [u8; 32]) -> [u8; 32] {
    let mut buffer = [0u8; 66];
    buffer[0] = 0x19;
    buffer[1] = 0x01;
    buffer[2..34].copy_from_slice(&domain);
    buffer[34..66].copy_from_slice(&struct_hash);
    Keccak256::digest(buffer).into()
}

fn address_word(address: &str) -> Result<[u8; 32]> {
    let address = normalize_address(address, "EIP-712 address")?;
    let bytes = hex::decode(&address[2..])
        .map_err(|error| SignerError::InvalidDkgProof(format!("EIP-712 address: {error}")))?;
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(&bytes);
    Ok(word)
}

fn uint_word(value: u128) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[16..].copy_from_slice(&value.to_be_bytes());
    word
}

pub(crate) fn decimal_word(value: &str) -> Result<[u8; 32]> {
    validate_decimal(value, "reservedKaId")?;
    let mut word = [0u8; 32];
    for character in value.chars() {
        let digit = character.to_digit(10).ok_or_else(|| {
            SignerError::InvalidDkgProof("reservedKaId is not decimal".to_string())
        })? as u16;
        let mut carry = digit;
        for byte in word.iter_mut().rev() {
            let next = (*byte as u16) * 10 + carry;
            *byte = (next & 0xff) as u8;
            carry = next >> 8;
        }
        if carry != 0 {
            return Err(SignerError::InvalidDkgProof(
                "reservedKaId exceeds uint256".to_string(),
            ));
        }
    }
    Ok(word)
}

fn fixed_32(value: &str, field: &str) -> Result<[u8; 32]> {
    let raw = value
        .trim()
        .strip_prefix("0x")
        .or_else(|| value.trim().strip_prefix("0X"))
        .unwrap_or(value.trim());
    if raw.len() != 64 || !raw.chars().all(|character| character.is_ascii_hexdigit()) {
        return Err(SignerError::InvalidDkgProof(format!(
            "{field} must be 32 bytes of hex"
        )));
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(raw, &mut out)
        .map_err(|error| SignerError::InvalidDkgProof(format!("{field}: {error}")))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::ecdsa::SigningKey;

    const TEST_AUTHOR: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
    // Public Anvil/Hardhat test key; never use for real funds.
    const TEST_KEY: &str = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    const LIVE_ROOT: &str = "0x4fef7e9d8ba3d59532b9db2c90d33558159503e37b147e91eb951388e93502f2";
    const LIVE_RESERVED_KA_ID: &str =
        "22860564109012503748279541991801267976130927324720960383030495877214674878473";

    fn live_quad() -> DkgQuadTerms {
        DkgQuadTerms {
            subject: "urn:dkg:pqc:data:vm".to_string(),
            predicate: "http://schema.org/name".to_string(),
            object: "\"PQC VM data\"".to_string(),
        }
    }

    fn live_attestation() -> DkgAuthorAttestation {
        DkgAuthorAttestation::new(
            LIVE_ROOT,
            TEST_AUTHOR,
            1,
            LIVE_RESERVED_KA_ID,
            31337,
            "0x000000000000000000000000000000000000c10a",
        )
        .unwrap()
    }

    #[test]
    fn recomputes_the_live_v10_root() {
        let root = structured_merkle_root_v10(&[live_quad()], &[]).unwrap();
        assert_eq!(format!("0x{}", hex::encode(root)), LIVE_ROOT);
        assert!(verify_merkle_root_v10(&[live_quad()], LIVE_ROOT, &[]).is_ok());
    }

    #[test]
    fn rejects_a_tampered_quad_or_root() {
        let mut tampered = live_quad();
        tampered.object = "\"PQC VM data!\"".to_string();
        assert!(
            verify_merkle_root_v10(&[tampered], LIVE_ROOT, &[]).is_err(),
            "tampered object must not match the live root"
        );
        assert!(verify_merkle_root_v10(
            &[live_quad()],
            "0x0000000000000000000000000000000000000000000000000000000000000001",
            &[]
        )
        .is_err());
    }

    #[test]
    fn author_attestation_digest_matches_ethers_v6_vector() {
        assert_eq!(
            live_attestation().eip712_digest().unwrap(),
            "0x52e2c9204cfcd785e1d37486f1cf1128dcd51285b88b1d88aa4750f6057e336f"
        );
    }

    #[test]
    fn recovers_author_from_compact_signature() {
        let attestation = live_attestation();
        let digest = attestation.eip712_digest_bytes().unwrap();
        let key = SigningKey::from_slice(&hex::decode(TEST_KEY).unwrap()).unwrap();
        let (signature, recovery_id) = key.sign_prehash_recoverable(&digest);
        let r = signature.r().to_bytes();
        let mut vs = signature.s().to_bytes();
        if recovery_id.to_byte() & 1 == 1 {
            vs[0] |= 0x80;
        }
        let recovered = attestation
            .recover_compact_signer(
                &format!("0x{}", hex::encode(r)),
                &format!("0x{}", hex::encode(vs)),
            )
            .unwrap();
        assert_eq!(recovered, TEST_AUTHOR.to_ascii_lowercase());

        let mut wrong = vs;
        wrong[0] ^= 0x80;
        assert!(attestation
            .recover_compact_signer(
                &format!("0x{}", hex::encode(r)),
                &format!("0x{}", hex::encode(wrong))
            )
            .is_err());
    }

    #[test]
    fn rejects_high_s_author_signature() {
        let attestation = live_attestation();
        let mut r = [0u8; 32];
        r[31] = 1;
        // 2^255 - 1: above n/2, below n, and its top bit is clear so the
        // EIP-2098 parity bit does not mask it.
        let mut s_high = [0xffu8; 32];
        s_high[0] = 0x7f;
        let high = EcdsaSignature::from_scalars(r, s_high).unwrap();
        let error = attestation
            .recover_compact_signer(
                &format!("0x{}", hex::encode(high.r().to_bytes())),
                &format!("0x{}", hex::encode(high.s().to_bytes())),
            )
            .unwrap_err()
            .to_string();
        assert!(error.contains("high S"), "{error}");
    }

    #[test]
    fn public_root_is_order_and_duplicate_invariant() {
        let quads = vec![
            DkgQuadTerms {
                subject: "urn:a".to_string(),
                predicate: "urn:p".to_string(),
                object: "\"one\"".to_string(),
            },
            DkgQuadTerms {
                subject: "urn:b".to_string(),
                predicate: "urn:p".to_string(),
                object: "\"two\"".to_string(),
            },
            DkgQuadTerms {
                subject: "urn:c".to_string(),
                predicate: "urn:q".to_string(),
                object: "\"three\"".to_string(),
            },
            DkgQuadTerms {
                subject: "urn:a".to_string(),
                predicate: "urn:p".to_string(),
                object: "\"one\"".to_string(),
            },
        ];
        let root = public_merkle_root_v10(&quads).unwrap();
        let mut reversed = quads.clone();
        reversed.reverse();
        assert_eq!(public_merkle_root_v10(&reversed).unwrap(), root);
        let mut rotated = quads.clone();
        rotated.rotate_left(2);
        assert_eq!(public_merkle_root_v10(&rotated).unwrap(), root);
        let mut duplicated = quads.clone();
        duplicated.extend(quads.iter().cloned());
        assert_eq!(public_merkle_root_v10(&duplicated).unwrap(), root);
        assert_ne!(
            public_merkle_root_v10(&quads[..2]).unwrap(),
            root,
            "dropping a distinct leaf must change the root"
        );
    }

    #[test]
    fn decimal_words_cover_uint256_boundaries() {
        assert_eq!(decimal_word("0").unwrap(), [0u8; 32]);
        let one = decimal_word("1").unwrap();
        assert_eq!(one[31], 1);
        assert!(one[..31].iter().all(|byte| *byte == 0));

        let u128_max = decimal_word("340282366920938463463374607431768211455").unwrap();
        assert!(u128_max[..16].iter().all(|byte| *byte == 0));
        assert!(u128_max[16..].iter().all(|byte| *byte == 0xff));

        let uint256_max = decimal_word(
            "115792089237316195423570985008687907853269984665640564039457584007913129639935",
        )
        .unwrap();
        assert!(uint256_max.iter().all(|byte| *byte == 0xff));
        assert!(decimal_word(
            "115792089237316195423570985008687907853269984665640564039457584007913129639936"
        )
        .is_err());
    }

    #[test]
    fn multi_leaf_tree_matches_dkg_shape() {
        // Leaves are sorted and deduplicated before pair hashing; this vector
        // was generated with ethers v6 keccak256 over the same three lines and
        // the one duplicate removed.
        let quads = vec![
            DkgQuadTerms {
                subject: "urn:a".to_string(),
                predicate: "urn:p".to_string(),
                object: "\"one\"".to_string(),
            },
            DkgQuadTerms {
                subject: "urn:b".to_string(),
                predicate: "urn:p".to_string(),
                object: "\"two\"".to_string(),
            },
            DkgQuadTerms {
                subject: "urn:a".to_string(),
                predicate: "urn:p".to_string(),
                object: "\"one\"".to_string(),
            },
        ];
        let root = public_merkle_root_v10(&quads).unwrap();
        assert_eq!(
            format!("0x{}", hex::encode(root)),
            "0xbf860f80cbe8be02ed358b775fdcf4b518d32637606933a624d858c4b6512425"
        );
    }
}
