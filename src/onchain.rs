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

const KNOWLEDGE_ASSET_CREATED: &str =
    "KnowledgeAssetCreated(uint256,address,string,bytes32,uint88,uint40,uint40,uint96,bool)";
const MAX_LOG_RANGE: u64 = 200;
const MAX_LOG_CHUNKS: u64 = 1_000;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatedEventReport {
    pub found: bool,
    pub root_ok: bool,
    pub expected_root: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_root: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transaction_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_number: Option<String>,
    pub logs_scanned: usize,
    pub errors: Vec<String>,
}

impl CreatedEventReport {
    pub fn is_valid(&self) -> bool {
        self.found && self.root_ok && self.errors.is_empty()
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

    crate::http_client::install_default_provider();
    let client = crate::http_client::build_public_https_client(config.timeout)?;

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
    let roots = decode_merkle_roots(&roots_data)?;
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

/// Replays `KnowledgeAssetCreated` logs for one KA and checks the mint root.
/// `from_block` accepts `0x` hex or a decimal block number; `latest` is
/// intentionally rejected so the caller chooses a bounded range.
pub async fn verify_created_event(
    config: &OnchainConfig,
    ka_id: &str,
    expected_root: &str,
    expected_author: &str,
    from_block: &str,
) -> Result<CreatedEventReport> {
    validate_decimal(ka_id, "kaId")?;
    validate_hex32(expected_root, "expectedRoot")?;
    let expected_author = normalize_address(expected_author, "expectedAuthor")?;
    let storage = normalize_address(&config.storage_contract, "storageContract")?;
    crate::http_client::install_default_provider();
    let client = crate::http_client::build_public_https_client(config.timeout)?;

    let ka_word = decimal_word(ka_id)?;
    let author_word = address_word(&expected_author)?;
    let topic0 = format!(
        "0x{}",
        hex::encode(Keccak256::digest(KNOWLEDGE_ASSET_CREATED.as_bytes()))
    );
    let mut errors = Vec::new();
    let latest = rpc_block_number(&client, config).await?;
    let mut from = normalize_block_number(from_block)?;
    let mut from_number = parse_hex_u64(&from, "from-block")?;
    if from_number > latest {
        return Ok(CreatedEventReport {
            found: false,
            root_ok: false,
            expected_root: expected_root.to_string(),
            event_root: None,
            transaction_hash: None,
            block_number: None,
            logs_scanned: 0,
            errors,
        });
    }
    let mut logs_scanned = 0usize;
    let mut chunks = 0u64;
    while from_number <= latest {
        if chunks >= MAX_LOG_CHUNKS {
            errors.push(format!(
                "event scan stopped after {MAX_LOG_CHUNKS} chunks; pass a closer from-block"
            ));
            break;
        }
        let to = (from_number + MAX_LOG_RANGE - 1).min(latest);
        let result = rpc_call(
            &client,
            config,
            "eth_getLogs",
            json!([{
                "address": storage,
                "fromBlock": from,
                "toBlock": format!("0x{to:x}"),
                "topics": [
                    topic0,
                    format!("0x{}", hex::encode(ka_word)),
                    format!("0x{}", hex::encode(author_word))
                ]
            }]),
        )
        .await?;
        let logs = result
            .as_array()
            .ok_or_else(|| SignerError::Onchain("eth_getLogs returned no array".to_string()))?;
        logs_scanned += logs.len();
        for log in logs {
            let data = log
                .get("data")
                .and_then(Value::as_str)
                .map(|value| decode_hex(value, "event data"))
                .transpose()?;
            let Some(data) = data else {
                continue;
            };
            match decode_created_root(&data) {
                Ok(root) => {
                    let event_root = format!("0x{}", hex::encode(root));
                    let root_ok = event_root.eq_ignore_ascii_case(expected_root);
                    return Ok(CreatedEventReport {
                        found: true,
                        root_ok,
                        expected_root: expected_root.to_string(),
                        event_root: Some(event_root),
                        transaction_hash: log
                            .get("transactionHash")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        block_number: log
                            .get("blockNumber")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        logs_scanned,
                        errors,
                    });
                }
                Err(error) => errors.push(error.to_string()),
            }
        }
        chunks += 1;
        if to == latest {
            break;
        }
        from_number = to + 1;
        from = format!("0x{from_number:x}");
    }
    Ok(CreatedEventReport {
        found: false,
        root_ok: false,
        expected_root: expected_root.to_string(),
        event_root: None,
        transaction_hash: None,
        block_number: None,
        logs_scanned,
        errors,
    })
}

fn normalize_block_number(value: &str) -> Result<String> {
    let value = value.trim();
    if value.eq_ignore_ascii_case("latest")
        || value.eq_ignore_ascii_case("pending")
        || value.eq_ignore_ascii_case("earliest")
    {
        return Err(SignerError::Onchain(
            "from-block must be a concrete block number".to_string(),
        ));
    }
    if let Some(raw) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        if raw.is_empty() || !raw.chars().all(|character| character.is_ascii_hexdigit()) {
            return Err(SignerError::Onchain("from-block is not hex".to_string()));
        }
        return Ok(value.to_string());
    }
    if value.is_empty() || !value.chars().all(|character| character.is_ascii_digit()) {
        return Err(SignerError::Onchain(
            "from-block must be a decimal or 0x-hex block number".to_string(),
        ));
    }
    Ok(format!(
        "0x{:x}",
        value
            .parse::<u64>()
            .map_err(|_| { SignerError::Onchain("from-block does not fit uint64".to_string()) })?
    ))
}

fn decode_created_root(data: &[u8]) -> Result<[u8; 32]> {
    // ABI head: [string offset, merkleRoot, byteSize, startEpoch, endEpoch,
    // tokenAmount, isImmutable]. The root is the second head word, before the
    // variable-length publishOperationId payload.
    if data.len() < 64 {
        return Err(SignerError::Onchain(
            "KnowledgeAssetCreated data is too short".to_string(),
        ));
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&data[32..64]);
    Ok(root)
}

fn address_word(address: &str) -> Result<[u8; 32]> {
    let address = normalize_address(address, "event address")?;
    let bytes = hex::decode(&address[2..])
        .map_err(|error| SignerError::Onchain(format!("event address: {error}")))?;
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(&bytes);
    Ok(word)
}

async fn rpc_chain_id(client: &reqwest::Client, config: &OnchainConfig) -> Result<u64> {
    let result = rpc_call(client, config, "eth_chainId", json!([])).await?;
    let value = result
        .as_str()
        .ok_or_else(|| SignerError::Onchain("eth_chainId returned a non-string".to_string()))?;
    parse_hex_u64(value, "eth_chainId")
}

async fn rpc_block_number(client: &reqwest::Client, config: &OnchainConfig) -> Result<u64> {
    let result = rpc_call(client, config, "eth_blockNumber", json!([])).await?;
    let value = result
        .as_str()
        .ok_or_else(|| SignerError::Onchain("eth_blockNumber returned a non-string".to_string()))?;
    parse_hex_u64(value, "eth_blockNumber")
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

fn decode_merkle_roots(data: &[u8]) -> Result<Vec<[u8; 32]>> {
    if data.len() < 64 {
        return Err(SignerError::Onchain(
            "getMerkleRoots return data is too short".to_string(),
        ));
    }
    let offset = read_usize(&data[..32], "array offset")?;
    let offset_end = offset
        .checked_add(32)
        .ok_or_else(|| SignerError::Onchain("getMerkleRoots array offset overflow".to_string()))?;
    if offset_end > data.len() {
        return Err(SignerError::Onchain(
            "getMerkleRoots array offset is out of bounds".to_string(),
        ));
    }
    let count = read_usize(&data[offset..offset_end], "array length")?;
    if count > 10_000 {
        return Err(SignerError::Onchain(
            "getMerkleRoots array is unreasonably large".to_string(),
        ));
    }
    let start = offset + 32;
    let element_size = 96;
    let end = start
        .checked_add(count * element_size)
        .ok_or_else(|| SignerError::Onchain("array length overflow".to_string()))?;
    if end > data.len() {
        return Err(SignerError::Onchain(
            "getMerkleRoots elements are out of bounds".to_string(),
        ));
    }
    let mut roots = Vec::with_capacity(count);
    for index in 0..count {
        let base = start + index * element_size;
        let mut root = [0u8; 32];
        root.copy_from_slice(&data[base + 32..base + 64]);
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
    use std::sync::{Arc, Mutex};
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
                                out.extend_from_slice(&[0u8; 32]);
                                out.extend_from_slice(&hex::decode(&ROOT[2..]).unwrap());
                                out.extend_from_slice(&word(1));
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

    #[tokio::test]
    async fn replays_knowledge_asset_created_root() {
        let topic0 = format!(
            "0x{}",
            hex::encode(Keccak256::digest(KNOWLEDGE_ASSET_CREATED.as_bytes()))
        );
        let ka_word = format!("0x{}", hex::encode(decimal_word(KA_ID).unwrap()));
        let author_word = format!("0x{}", hex::encode(address_word(OWNER).unwrap()));
        let mut data = Vec::new();
        data.extend_from_slice(&word(224));
        data.extend_from_slice(&hex::decode(&ROOT[2..]).unwrap());
        for value in [1u64, 2, 3, 4, 1] {
            data.extend_from_slice(&word(value));
        }
        data.extend_from_slice(&word(4));
        let mut operation = [0u8; 32];
        operation[..4].copy_from_slice(b"op-1");
        data.extend_from_slice(&operation);
        let event_data = format!("0x{}", hex::encode(data));
        let app = Router::new().route(
            "/",
            post(move |Json(body): Json<Value>| {
                let topic0 = topic0.clone();
                let ka_word = ka_word.clone();
                let author_word = author_word.clone();
                let event_data = event_data.clone();
                async move {
                    let result = match body["method"].as_str().unwrap_or_default() {
                        "eth_blockNumber" => json!("0x20"),
                        "eth_getLogs" => json!([{
                            "address": STORAGE,
                            "topics": [topic0, ka_word, author_word],
                            "data": event_data,
                            "blockNumber": "0x10",
                            "transactionHash": "0xabc"
                        }]),
                        _ => json!([]),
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
        let report = verify_created_event(&config, KA_ID, ROOT, OWNER, "0x0")
            .await
            .unwrap();
        assert!(report.is_valid(), "{report:?}");
        assert_eq!(report.event_root.as_deref(), Some(ROOT));

        let tampered = verify_created_event(
            &config,
            KA_ID,
            "0x0000000000000000000000000000000000000000000000000000000000000001",
            OWNER,
            "0x0",
        )
        .await
        .unwrap();
        assert!(!tampered.is_valid());
        assert!(!tampered.root_ok);
        server.abort();
    }

    fn roots_data(roots: &[[u8; 32]]) -> String {
        // getMerkleRoots returns (address publisher, bytes32 merkleRoot,
        // uint256 timestamp)[] — a dynamic array of 96-byte structs.
        let mut out = Vec::new();
        out.extend_from_slice(&word(32));
        out.extend_from_slice(&word(roots.len() as u64));
        for (index, root) in roots.iter().enumerate() {
            let mut publisher = [0u8; 32];
            publisher[12..].copy_from_slice(&hex::decode(&OWNER[2..]).unwrap());
            out.extend_from_slice(&publisher);
            out.extend_from_slice(root);
            out.extend_from_slice(&word(index as u64 + 1));
        }
        format!("0x{}", hex::encode(out))
    }

    #[tokio::test]
    async fn uses_latest_of_multiple_merkle_roots() {
        let older =
            "0x1111111111111111111111111111111111111111111111111111111111111111".to_string();
        let middle =
            "0x2222222222222222222222222222222222222222222222222222222222222222".to_string();
        let latest = ROOT.to_string();
        let mut roots = Vec::new();
        for root in [&older, &middle, &latest] {
            let mut bytes = [0u8; 32];
            bytes.copy_from_slice(&hex::decode(&root[2..]).unwrap());
            roots.push(bytes);
        }
        let payload = roots_data(&roots);
        let roots_selector = selector(GET_MERKLE_ROOTS);
        let owner_selector = selector(OWNER_OF);
        let app = Router::new().route(
            "/",
            post(move |Json(body): Json<Value>| {
                let roots_selector = roots_selector.clone();
                let owner_selector = owner_selector.clone();
                let payload = payload.clone();
                async move {
                    let result = match body["method"].as_str().unwrap() {
                        "eth_chainId" => json!("0x7a69"),
                        "eth_call" => {
                            let data = body["params"][0]["data"].as_str().unwrap();
                            if data.starts_with(&roots_selector) {
                                json!(payload)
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
        assert!(report.is_valid, "{report:?}");
        assert_eq!(report.roots_count, 3);
        assert_eq!(report.latest_root.as_deref(), Some(ROOT));

        // An older root in the stack must not satisfy the current seal.
        let report = verify_onchain(&config, 31337, KA_ID, &older, OWNER)
            .await
            .unwrap();
        assert!(!report.is_valid);
        assert!(!report.root_ok);
        assert_eq!(report.latest_root.as_deref(), Some(ROOT));
        server.abort();
    }

    #[tokio::test]
    async fn scans_created_event_in_200_block_chunks() {
        let topic0 = format!(
            "0x{}",
            hex::encode(Keccak256::digest(KNOWLEDGE_ASSET_CREATED.as_bytes()))
        );
        let ka_word = format!("0x{}", hex::encode(decimal_word(KA_ID).unwrap()));
        let author_word = format!("0x{}", hex::encode(address_word(OWNER).unwrap()));
        let mut data = Vec::new();
        data.extend_from_slice(&word(224));
        data.extend_from_slice(&hex::decode(&ROOT[2..]).unwrap());
        for value in [1u64, 2, 3, 4, 1] {
            data.extend_from_slice(&word(value));
        }
        data.extend_from_slice(&word(4));
        let mut operation = [0u8; 32];
        operation[..4].copy_from_slice(b"op-1");
        data.extend_from_slice(&operation);
        let event_data = format!("0x{}", hex::encode(data));

        let calls = Arc::new(Mutex::new(Vec::<(u64, u64)>::new()));
        let handler_calls = Arc::clone(&calls);
        let app = Router::new().route(
            "/",
            post(move |Json(body): Json<Value>| {
                let calls = Arc::clone(&handler_calls);
                let topic0 = topic0.clone();
                let ka_word = ka_word.clone();
                let author_word = author_word.clone();
                let event_data = event_data.clone();
                async move {
                    let result = match body["method"].as_str().unwrap_or_default() {
                        // 700 blocks; the event sits in the final chunk.
                        "eth_blockNumber" => json!("0x2bc"),
                        "eth_getLogs" => {
                            let filter = &body["params"][0];
                            let from =
                                parse_hex_u64(filter["fromBlock"].as_str().unwrap(), "fromBlock")
                                    .unwrap();
                            let to = parse_hex_u64(filter["toBlock"].as_str().unwrap(), "toBlock")
                                .unwrap();
                            calls.lock().unwrap().push((from, to));
                            if from <= 670 && 670 <= to {
                                json!([{
                                    "address": STORAGE,
                                    "topics": [topic0, ka_word, author_word],
                                    "data": event_data,
                                    "blockNumber": "0x29e",
                                    "transactionHash": "0xabc"
                                }])
                            } else {
                                json!([])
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
        let report = verify_created_event(&config, KA_ID, ROOT, OWNER, "0x0")
            .await
            .unwrap();
        assert!(report.is_valid(), "{report:?}");
        assert_eq!(report.block_number.as_deref(), Some("0x29e"));

        let ranges = calls.lock().unwrap().clone();
        assert_eq!(ranges, vec![(0, 199), (200, 399), (400, 599), (600, 700)]);
        assert!(ranges.iter().all(|(from, to)| to - from < 200));
        server.abort();
    }
}
