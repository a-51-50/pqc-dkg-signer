//! Optional on-chain cross-check for a DKG V10 Knowledge Asset.
//!
//! This does not replace the Merkle/author verification. It reads the current
//! root stack and ERC-721 owner from `DKGKnowledgeAssets` over plain EVM
//! JSON-RPC, so an operator can pin the off-chain proof to live chain state.

use crate::dkg_verify::decimal_word;
use crate::error::{Result, SignerError};
use crate::types::{normalize_address, validate_decimal, validate_hex32};
use serde::Serialize;
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};
use std::time::Duration;
use url::Url;

const GET_MERKLE_ROOTS: &str = "getMerkleRoots(uint256)";
const OWNER_OF: &str = "ownerOf(uint256)";

#[derive(Clone)]
pub struct OnchainConfig {
    /// EVM JSON-RPC endpoint. May contain a provider API key in the path, so it
    /// is redacted from Debug output.
    pub rpc_url: Url,
    /// `DKGKnowledgeAssets` ERC-721 / root-stack contract.
    pub storage_contract: String,
    pub timeout: Duration,
}

impl std::fmt::Debug for OnchainConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OnchainConfig")
            .field("rpc_host", &self.rpc_url.host_str())
            .field("storage_contract", &self.storage_contract)
            .field("timeout", &self.timeout)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OnchainReport {
    pub is_valid: bool,
    pub chain_id_ok: bool,
    pub root_ok: bool,
    pub owner_ok: bool,
    pub expected_root: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_root: Option<String>,
    pub roots_count: usize,
    pub expected_owner: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    pub errors: Vec<String>,
}

/// Reads chain state and checks the chain id, latest root and current owner.
pub async fn verify_onchain(
    config: &OnchainConfig,
    chain_id: u64,
    ka_id: &str,
    expected_root: &str,
    expected_owner: &str,
) -> Result<OnchainReport> {
    validate_decimal(ka_id, "kaId")?;
    validate_hex32(expected_root, "expectedRoot")?;
    let expected_owner = normalize_address(expected_owner, "expectedOwner")?;
    let storage = normalize_address(&config.storage_contract, "storageContract")?;
    if chain_id == 0 {
        return Err(SignerError::Onchain(
            "chainId must be greater than zero".to_string(),
        ));
    }

    let client = reqwest::Client::builder()
        .timeout(config.timeout)
        .build()
        .map_err(|error| SignerError::Onchain(format!("HTTP client: {error}")))?;

    let mut errors = Vec::new();
    let remote_chain = rpc_chain_id(&client, config).await?;
    let chain_id_ok = remote_chain == chain_id;
    if !chain_id_ok {
        errors.push(format!(
            "RPC chainId {remote_chain} does not match seal chainId {chain_id}"
        ));
    }

    let ka_word = decimal_word(ka_id)?;
    let roots_data = call_contract(
        &client,
        config,
        &storage,
        &encode_call(GET_MERKLE_ROOTS, &ka_word),
    )
    .await?;
    let roots = decode_bytes32_array(&roots_data)?;
    let latest_root = roots.last().map(|root| format!("0x{}", hex::encode(root)));
    let root_ok = latest_root
        .as_deref()
        .is_some_and(|root| root.eq_ignore_ascii_case(expected_root));
    if !root_ok {
        match &latest_root {
            Some(root) => errors.push(format!(
                "on-chain latest root {root} does not match expected {expected_root}"
            )),
            None => errors.push("on-chain KA has no Merkle roots".to_string()),
        }
    }

    let owner_data =
        call_contract(&client, config, &storage, &encode_call(OWNER_OF, &ka_word)).await?;
    let owner = decode_address(&owner_data)?;
    let owner_ok = owner.eq_ignore_ascii_case(&expected_owner);
    if !owner_ok {
        errors.push(format!(
            "on-chain owner {owner} does not match expected {expected_owner}"
        ));
    }

    Ok(OnchainReport {
        is_valid: chain_id_ok && root_ok && owner_ok && errors.is_empty(),
        chain_id_ok,
        root_ok,
        owner_ok,
        expected_root: expected_root.to_string(),
        latest_root,
        roots_count: roots.len(),
        expected_owner,
        owner: Some(owner),
        errors,
    })
}

async fn rpc_chain_id(client: &reqwest::Client, config: &OnchainConfig) -> Result<u64> {
    let result = rpc_call(client, config, "eth_chainId", json!([])).await?;
    let value = result
        .as_str()
        .ok_or_else(|| SignerError::Onchain("eth_chainId returned a non-string".to_string()))?;
    parse_hex_u64(value, "eth_chainId")
}

async fn call_contract(
    client: &reqwest::Client,
    config: &OnchainConfig,
    to: &str,
    data: &[u8],
) -> Result<Vec<u8>> {
    let result = rpc_call(
        client,
        config,
        "eth_call",
        json!([
            { "to": to, "data": format!("0x{}", hex::encode(data)) },
            "latest"
        ]),
    )
    .await?;
    let value = result
        .as_str()
        .ok_or_else(|| SignerError::Onchain("eth_call returned a non-string".to_string()))?;
    decode_hex(value, "eth_call")
}

async fn rpc_call(
    client: &reqwest::Client,
    config: &OnchainConfig,
    method: &str,
    params: Value,
) -> Result<Value> {
    let response = client
        .post(config.rpc_url.as_str())
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        }))
        .send()
        .await
        .map_err(|error| SignerError::Onchain(format!("{method}: {error}")))?;
    let status = response.status();
    let text = response
        .text()
        .await
        .map_err(|error| SignerError::Onchain(format!("{method}: body: {error}")))?;
    if !status.is_success() {
        let detail = text.chars().take(512).collect::<String>();
        return Err(SignerError::Onchain(format!(
            "{method} returned HTTP {status}: {detail}"
        )));
    }
    let body: Value = serde_json::from_str(&text)?;
    if let Some(error) = body.get("error") {
        return Err(SignerError::Onchain(format!("{method}: {error}")));
    }
    body.get("result")
        .cloned()
        .ok_or_else(|| SignerError::Onchain(format!("{method}: response has no result")))
}

fn encode_call(signature: &str, argument: &[u8; 32]) -> Vec<u8> {
    let selector = &Keccak256::digest(signature.as_bytes())[..4];
    let mut data = Vec::with_capacity(36);
    data.extend_from_slice(selector);
    data.extend_from_slice(argument);
    data
}

fn decode_hex(value: &str, field: &str) -> Result<Vec<u8>> {
    let raw = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .ok_or_else(|| SignerError::Onchain(format!("{field} is not 0x-prefixed hex")))?;
    hex::decode(raw).map_err(|error| SignerError::Onchain(format!("{field}: {error}")))
}

fn parse_hex_u64(value: &str, field: &str) -> Result<u64> {
    let raw = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    u64::from_str_radix(raw, 16).map_err(|error| SignerError::Onchain(format!("{field}: {error}")))
}

fn read_usize(word: &[u8], field: &str) -> Result<usize> {
    if word.len() != 32 || word[..24].iter().any(|byte| *byte != 0) {
        return Err(SignerError::Onchain(format!(
            "{field} does not fit a machine word"
        )));
    }
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&word[24..]);
    usize::try_from(u64::from_be_bytes(bytes))
        .map_err(|_| SignerError::Onchain(format!("{field} does not fit usize")))
}

fn decode_bytes32_array(data: &[u8]) -> Result<Vec<[u8; 32]>> {
    if data.len() < 64 {
        return Err(SignerError::Onchain(
            "getMerkleRoots return data is too short".to_string(),
        ));
    }
    let offset = read_usize(&data[..32], "array offset")?;
    if offset + 32 > data.len() {
        return Err(SignerError::Onchain(
            "getMerkleRoots array offset is out of bounds".to_string(),
        ));
    }
    let count = read_usize(&data[offset..offset + 32], "array length")?;
    if count > 10_000 {
        return Err(SignerError::Onchain(
            "getMerkleRoots array is unreasonably large".to_string(),
        ));
    }
    let start = offset + 32;
    let end = start
        .checked_add(count * 32)
        .ok_or_else(|| SignerError::Onchain("array length overflow".to_string()))?;
    if end > data.len() {
        return Err(SignerError::Onchain(
            "getMerkleRoots elements are out of bounds".to_string(),
        ));
    }
    let mut roots = Vec::with_capacity(count);
    for index in 0..count {
        let mut root = [0u8; 32];
        root.copy_from_slice(&data[start + index * 32..start + (index + 1) * 32]);
        roots.push(root);
    }
    Ok(roots)
}

fn decode_address(data: &[u8]) -> Result<String> {
    if data.len() < 32 || data[..12].iter().any(|byte| *byte != 0) {
        return Err(SignerError::Onchain(
            "ownerOf return data is not a 20-byte address".to_string(),
        ));
    }
    Ok(format!("0x{}", hex::encode(&data[12..32])))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::post;
    use axum::{Json, Router};
    use std::time::Duration;
    use tokio::net::TcpListener;

    const STORAGE: &str = "0x00000000000000000000000000000000000000aa";
    const OWNER: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
    const KA_ID: &str =
        "22860564109012503748279541991801267976130927324720960383030495877214674878473";
    const ROOT: &str = "0x4fef7e9d8ba3d59532b9db2c90d33558159503e37b147e91eb951388e93502f2";

    fn selector(signature: &str) -> String {
        format!(
            "0x{}",
            hex::encode(&Keccak256::digest(signature.as_bytes())[..4])
        )
    }

    #[tokio::test]
    async fn verifies_chain_root_and_owner() {
        let roots_selector = selector(GET_MERKLE_ROOTS);
        let owner_selector = selector(OWNER_OF);
        let app = Router::new().route(
            "/",
            post(move |Json(body): Json<Value>| {
                let roots_selector = roots_selector.clone();
                let owner_selector = owner_selector.clone();
                async move {
                    let result = match body["method"].as_str().unwrap() {
                        "eth_chainId" => json!("0x7a69"),
                        "eth_call" => {
                            let data = body["params"][0]["data"].as_str().unwrap();
                            if data.starts_with(&roots_selector) {
                                let mut out = Vec::new();
                                out.extend_from_slice(&word(32));
                                out.extend_from_slice(&word(1));
                                out.extend_from_slice(&hex::decode(&ROOT[2..]).unwrap());
                                json!(format!("0x{}", hex::encode(out)))
                            } else if data.starts_with(&owner_selector) {
                                let mut out = vec![0u8; 12];
                                out.extend_from_slice(&hex::decode(&OWNER[2..]).unwrap());
                                json!(format!("0x{}", hex::encode(out)))
                            } else {
                                json!("0x")
                            }
                        }
                        _ => json!(null),
                    };
                    Json(json!({"jsonrpc": "2.0", "id": 1, "result": result}))
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let config = OnchainConfig {
            rpc_url: Url::parse(&format!("http://{addr}/")).unwrap(),
            storage_contract: STORAGE.to_string(),
            timeout: Duration::from_secs(5),
        };
        let report = verify_onchain(&config, 31337, KA_ID, ROOT, OWNER)
            .await
            .unwrap();
        assert!(report.is_valid, "{:?}", report);
        assert_eq!(report.roots_count, 1);
        assert_eq!(
            report.owner.as_deref(),
            Some("0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266")
        );

        let report = verify_onchain(
            &config,
            31337,
            KA_ID,
            "0x0000000000000000000000000000000000000000000000000000000000000001",
            OWNER,
        )
        .await
        .unwrap();
        assert!(!report.is_valid);
        assert!(!report.root_ok);

        let report = verify_onchain(
            &config,
            31337,
            KA_ID,
            ROOT,
            "0x0000000000000000000000000000000000000001",
        )
        .await
        .unwrap();
        assert!(!report.is_valid);
        assert!(!report.owner_ok);
        server.abort();
    }

    fn word(value: u64) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[24..].copy_from_slice(&value.to_be_bytes());
        out
    }
}
