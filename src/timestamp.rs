//! Minimal RFC 3161 timestamp client for evidence bundles.
//!
//! The client builds a DER `TimeStampReq` for the SHA-256 digest of a byte
//! sequence, posts it to a TSA and parses the `TimeStampResp`. It validates the
//! PKI status, the token presence, the message imprint and the request nonce.
//!
//! It deliberately does **not** validate the CMS signature of the timestamp
//! token or the TSA certificate chain. That requires a CMS/PKI stack and a
//! configured TSA trust anchor. Keep the raw `.tsr` reply and verify it with
//! `openssl ts -verify` (or a future CMS verifier) for full legal weight. The
//! checks here prove that the reply is well formed, granted and bound to the
//! exact bundle bytes and nonce.

use crate::error::{Result, SignerError};
use crate::http_client::build_public_https_client;
use crate::types::now_rfc3339;
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::Duration;

pub const TIMESTAMP_QUERY_CONTENT_TYPE: &str = "application/timestamp-query";
pub const TIMESTAMP_REPLY_CONTENT_TYPE: &str = "application/timestamp-reply";
pub const TIMESTAMP_METADATA_TYPE: &str = "DkgPqcTimestampMetadata";
pub const TIMESTAMP_METADATA_VERSION: u32 = 1;

/// `id-sha256` AlgorithmIdentifier with an explicit NULL parameter.
const SHA256_ALGORITHM_IDENTIFIER: &[u8] = &[
    0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00,
];
/// `id-sha256` OID content octets (without tag and length).
const SHA256_OID_CONTENT: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
/// `id-ct-TSTInfo` OID content octets.
const TSTINFO_OID_CONTENT: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04,
];

const MAX_REPLY_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimestampMetadata {
    #[serde(rename = "type", default = "metadata_type")]
    pub metadata_type: String,
    #[serde(default = "metadata_version")]
    pub version: u32,
    pub tsa_url: String,
    pub digest_algorithm: String,
    /// SHA-256 of the timestamped bytes, lowercase hex.
    pub message_imprint: String,
    /// Request nonce, lowercase hex.
    pub nonce: String,
    pub created_at: String,
    pub request_sha256: String,
    pub reply_sha256: String,
    pub request_bytes: usize,
    pub reply_bytes: usize,
    pub content_type: String,
    pub status: u8,
    pub status_text: String,
    pub granted: bool,
    pub token_present: bool,
    pub token_bytes: usize,
    pub token_sha256: String,
    pub token_imprint_matches: bool,
    pub token_nonce_matches: bool,
    pub token_gen_time: Option<String>,
    pub token_policy: Option<String>,
    pub token_serial_number: Option<String>,
}

fn metadata_type() -> String {
    TIMESTAMP_METADATA_TYPE.to_string()
}

fn metadata_version() -> u32 {
    TIMESTAMP_METADATA_VERSION
}

#[derive(Debug, Clone)]
pub struct TimestampOutcome {
    pub reply: Vec<u8>,
    pub metadata: TimestampMetadata,
}

#[derive(Debug, Clone)]
pub struct ParsedTimestampReply {
    pub status: u8,
    pub status_text: Vec<String>,
    pub token: Option<Vec<u8>>,
    pub tst_info: Option<TstInfo>,
}

#[derive(Debug, Clone)]
pub struct TstInfo {
    pub policy: String,
    pub imprint: Vec<u8>,
    pub serial_number: String,
    pub gen_time: String,
    pub nonce: Option<u64>,
}

impl ParsedTimestampReply {
    pub fn granted(&self) -> bool {
        matches!(self.status, 0 | 1) && self.token.is_some()
    }
}

/// Builds a DER `TimeStampReq` with `certReq = TRUE`.
pub fn build_timestamp_request(imprint: &[u8; 32], nonce: u64) -> Vec<u8> {
    let message_imprint = der_sequence(&[
        SHA256_ALGORITHM_IDENTIFIER.to_vec(),
        der_octet_string(imprint),
    ]);
    let body = [
        der_integer_u64(1),
        message_imprint,
        der_integer_u64(nonce),
        der_boolean(true),
    ];
    der_sequence(&body)
}

/// Parses a DER `TimeStampResp` into its PKI status and optional token.
pub fn parse_timestamp_reply(reply: &[u8]) -> Result<ParsedTimestampReply> {
    let mut outer = DerReader::new(reply);
    let response = outer.expect_tlv(0x30, "TimeStampResp")?;
    outer.finish()?;

    let mut response = DerReader::new(response);
    let status_info = response.expect_tlv(0x30, "PKIStatusInfo")?;
    let mut status = DerReader::new(status_info);
    let mut parsed_status = None;
    let mut status_text = Vec::new();
    while !status.is_empty() {
        let tlv = status.read_tlv()?;
        match tlv.tag {
            0x02 if parsed_status.is_none() => {
                parsed_status = Some(der_u64(tlv.content)?);
            }
            0x30 => {
                let mut texts = DerReader::new(tlv.content);
                while !texts.is_empty() {
                    let text = texts.read_tlv()?;
                    if matches!(text.tag, 0x0c | 0x13 | 0x16) {
                        status_text.push(String::from_utf8_lossy(text.content).into_owned());
                    }
                }
            }
            _ => {}
        }
    }
    let status = match parsed_status {
        Some(status) if status <= u8::MAX as u64 => status as u8,
        Some(_) => {
            return Err(SignerError::Timestamp(
                "PKIStatus is out of range".to_string(),
            ))
        }
        None => {
            return Err(SignerError::Timestamp(
                "PKIStatusInfo has no status".to_string(),
            ))
        }
    };

    let token = if response.is_empty() {
        None
    } else {
        let tlv = response.read_tlv()?;
        if tlv.tag != 0x30 {
            return Err(SignerError::Timestamp(
                "timeStampToken is not a SEQUENCE".to_string(),
            ));
        }
        response.finish()?;
        Some(tlv.raw.to_vec())
    };

    let tst_info = match &token {
        Some(token) => Some(extract_tst_info(token)?),
        None => None,
    };

    Ok(ParsedTimestampReply {
        status,
        status_text,
        token,
        tst_info,
    })
}

/// Verifies that a parsed reply is granted and bound to `imprint` and `nonce`.
pub fn verify_timestamp_reply(
    reply: &[u8],
    imprint: &[u8; 32],
    expected_nonce: Option<u64>,
) -> Result<ParsedTimestampReply> {
    let parsed = parse_timestamp_reply(reply)?;
    if !parsed.granted() {
        return Err(SignerError::Timestamp(format!(
            "TSA did not grant the request (status {}, {})",
            parsed.status,
            parsed.status_text.join("; ")
        )));
    }
    let tst_info = parsed
        .tst_info
        .as_ref()
        .ok_or_else(|| SignerError::Timestamp("timestamp token has no TSTInfo".to_string()))?;
    if tst_info.imprint != imprint {
        return Err(SignerError::Timestamp(
            "timestamp token message imprint does not match the data".to_string(),
        ));
    }
    if let Some(expected_nonce) = expected_nonce {
        match tst_info.nonce {
            Some(nonce) if nonce == expected_nonce => {}
            Some(_) => {
                return Err(SignerError::Timestamp(
                    "timestamp token nonce does not match the request".to_string(),
                ))
            }
            None => {
                return Err(SignerError::Timestamp(
                    "timestamp token is missing the request nonce".to_string(),
                ))
            }
        }
    }
    Ok(parsed)
}

pub struct TimestampClient {
    client: Client,
    url: String,
}

impl TimestampClient {
    pub fn new(tsa_url: &str, timeout: Duration) -> Result<Self> {
        validate_tsa_url(tsa_url)?;
        let client = build_public_https_client(timeout)?;
        Ok(Self {
            client,
            url: tsa_url.to_string(),
        })
    }

    pub async fn stamp(&self, data: &[u8]) -> Result<TimestampOutcome> {
        let mut nonce_bytes = [0u8; 8];
        getrandom::getrandom(&mut nonce_bytes)
            .map_err(|error| SignerError::Timestamp(format!("nonce generation failed: {error}")))?;
        let nonce = u64::from_be_bytes(nonce_bytes) & 0x7fff_ffff_ffff_ffff;
        self.stamp_with_nonce(data, if nonce == 0 { 1 } else { nonce })
            .await
    }

    pub async fn stamp_with_nonce(&self, data: &[u8], nonce: u64) -> Result<TimestampOutcome> {
        let imprint: [u8; 32] = Sha256::digest(data).into();
        let request = build_timestamp_request(&imprint, nonce);
        let response = self
            .client
            .post(&self.url)
            .header(CONTENT_TYPE, TIMESTAMP_QUERY_CONTENT_TYPE)
            .header(ACCEPT, TIMESTAMP_REPLY_CONTENT_TYPE)
            .body(request.clone())
            .send()
            .await
            .map_err(|error| SignerError::Timestamp(format!("TSA request failed: {error}")))?;
        let http_status = response.status();
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_string();
        if !http_status.is_success() {
            return Err(SignerError::Timestamp(format!(
                "TSA returned HTTP {http_status}"
            )));
        }
        if let Some(length) = response.content_length() {
            if length > MAX_REPLY_BYTES as u64 {
                return Err(SignerError::Timestamp(format!(
                    "TSA reply is {length} bytes, above the {MAX_REPLY_BYTES} byte limit"
                )));
            }
        }
        let mut reply = Vec::new();
        let mut response = response;
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| SignerError::Timestamp(format!("TSA reply read failed: {error}")))?
        {
            if reply.len().saturating_add(chunk.len()) > MAX_REPLY_BYTES {
                return Err(SignerError::Timestamp(format!(
                    "TSA reply exceeds the {MAX_REPLY_BYTES} byte limit"
                )));
            }
            reply.extend_from_slice(&chunk);
        }
        let media_type = content_type
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if media_type != TIMESTAMP_REPLY_CONTENT_TYPE {
            return Err(SignerError::Timestamp(format!(
                "unexpected TSA content type: {content_type:?}"
            )));
        }

        let metadata = build_metadata(&self.url, &request, &reply, &imprint, nonce, content_type)?;

        Ok(TimestampOutcome { reply, metadata })
    }
}

fn build_metadata(
    tsa_url: &str,
    request: &[u8],
    reply: &[u8],
    imprint: &[u8; 32],
    nonce: u64,
    content_type: String,
) -> Result<TimestampMetadata> {
    let parsed = verify_timestamp_reply(reply, imprint, Some(nonce))?;
    let token = parsed.token.as_deref().unwrap_or_default();
    let tst_info = parsed.tst_info.as_ref();
    Ok(TimestampMetadata {
        metadata_type: TIMESTAMP_METADATA_TYPE.to_string(),
        version: TIMESTAMP_METADATA_VERSION,
        tsa_url: tsa_url.to_string(),
        digest_algorithm: "sha256".to_string(),
        message_imprint: hex::encode(imprint),
        nonce: format!("{nonce:016x}"),
        created_at: now_rfc3339()?,
        request_sha256: format!("sha256:{}", hex::encode(Sha256::digest(request))),
        reply_sha256: format!("sha256:{}", hex::encode(Sha256::digest(reply))),
        request_bytes: request.len(),
        reply_bytes: reply.len(),
        content_type,
        status: parsed.status,
        status_text: parsed.status_text.join("; "),
        granted: parsed.granted(),
        token_present: !token.is_empty(),
        token_bytes: token.len(),
        token_sha256: format!("sha256:{}", hex::encode(Sha256::digest(token))),
        token_imprint_matches: tst_info.is_some_and(|info| info.imprint == *imprint),
        token_nonce_matches: tst_info.is_some_and(|info| info.nonce == Some(nonce)),
        token_gen_time: tst_info.map(|info| info.gen_time.clone()),
        token_policy: tst_info.map(|info| info.policy.clone()),
        token_serial_number: tst_info.map(|info| info.serial_number.clone()),
    })
}

/// Rejects plaintext TSA URLs except for explicit loopback test servers.
pub fn validate_tsa_url(value: &str) -> Result<()> {
    let parsed = url::Url::parse(value)
        .map_err(|error| SignerError::Timestamp(format!("invalid TSA URL: {error}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SignerError::Timestamp(
            "TSA URLs must not contain credentials".to_string(),
        ));
    }
    match parsed.scheme() {
        "https" => Ok(()),
        "http" => {
            let host = parsed.host_str().unwrap_or_default();
            if matches!(host, "127.0.0.1" | "::1" | "localhost") {
                Ok(())
            } else {
                Err(SignerError::Timestamp(
                    "plaintext TSA URLs are only allowed on loopback".to_string(),
                ))
            }
        }
        scheme => Err(SignerError::Timestamp(format!(
            "unsupported TSA URL scheme: {scheme}"
        ))),
    }
}

/// Verifies the CMS token signature and TSA certificate chain with the
/// OpenSSL `ts` command.
///
/// This is optional because it requires an OpenSSL 3.x binary. The built-in
/// parser intentionally does not implement CMS path validation; use this
/// helper when a trusted TSA CA is available.
pub fn verify_timestamp_with_openssl(
    openssl_bin: &str,
    reply_path: &Path,
    data_path: &Path,
    tsa_ca_path: &Path,
) -> Result<()> {
    if openssl_bin.trim().is_empty() {
        return Err(SignerError::Timestamp(
            "OpenSSL binary name is empty".to_string(),
        ));
    }
    for path in [reply_path, data_path, tsa_ca_path] {
        if !path.is_file() {
            return Err(SignerError::Timestamp(format!(
                "{} is not a file",
                path.display()
            )));
        }
    }
    let output = std::process::Command::new(openssl_bin.trim())
        .args(["ts", "-verify", "-in"])
        .arg(reply_path)
        .arg("-data")
        .arg(data_path)
        .arg("-CAfile")
        .arg(tsa_ca_path)
        .output()
        .map_err(|error| SignerError::Timestamp(format!("could not run {openssl_bin}: {error}")))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr: String = stderr.chars().take(2000).collect();
        Err(SignerError::Timestamp(format!(
            "OpenSSL rejected the timestamp token: {}",
            stderr.trim()
        )))
    }
}

fn extract_tst_info(token: &[u8]) -> Result<TstInfo> {
    let mut outer = DerReader::new(token);
    let content_info = outer.expect_tlv(0x30, "ContentInfo")?;
    outer.finish()?;

    let mut content_info = DerReader::new(content_info);
    let content_type = content_info.read_tlv()?;
    if content_type.tag != 0x06 {
        return Err(SignerError::Timestamp(
            "ContentInfo.contentType is not an OID".to_string(),
        ));
    }
    // signedData is 1.2.840.113549.1.7.2.
    if content_type.content != [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02].as_slice() {
        return Err(SignerError::Timestamp(
            "timestamp token is not CMS SignedData".to_string(),
        ));
    }
    let explicit = content_info.expect_tlv(0xa0, "ContentInfo.content")?;
    content_info.finish()?;

    let mut explicit = DerReader::new(explicit);
    let signed_data = explicit.expect_tlv(0x30, "SignedData")?;
    explicit.finish()?;

    let mut signed_data = DerReader::new(signed_data);
    let _version = signed_data.expect_tlv(0x02, "SignedData.version")?;
    let _digest_algorithms = signed_data.expect_tlv(0x31, "SignedData.digestAlgorithms")?;
    let encap = signed_data.expect_tlv(0x30, "encapContentInfo")?;

    let mut encap = DerReader::new(encap);
    let encap_type = encap.read_tlv()?;
    if encap_type.tag != 0x06 {
        return Err(SignerError::Timestamp(
            "encapContentInfo.eContentType is not an OID".to_string(),
        ));
    }
    if encap_type.content != TSTINFO_OID_CONTENT {
        return Err(SignerError::Timestamp(
            "timestamp token does not encapsulate TSTInfo".to_string(),
        ));
    }
    let econtent = encap.expect_tlv(0xa0, "encapContentInfo.eContent")?;
    encap.finish()?;

    let mut econtent = DerReader::new(econtent);
    let octets = econtent.expect_tlv(0x04, "eContent OCTET STRING")?;
    econtent.finish()?;

    parse_tst_info(octets)
}

fn parse_tst_info(bytes: &[u8]) -> Result<TstInfo> {
    let mut outer = DerReader::new(bytes);
    let content = outer.expect_tlv(0x30, "TSTInfo")?;
    outer.finish()?;

    let mut info = DerReader::new(content);
    let version = info.expect_tlv(0x02, "TSTInfo.version")?;
    if der_u64(version)? != 1 {
        return Err(SignerError::Timestamp(
            "unsupported TSTInfo version".to_string(),
        ));
    }
    let policy = info.expect_tlv(0x06, "TSTInfo.policy")?;
    let policy = decode_oid(policy)?;
    let imprint = info.expect_tlv(0x30, "TSTInfo.messageImprint")?;
    let mut imprint_reader = DerReader::new(imprint);
    let algorithm = imprint_reader.expect_tlv(0x30, "messageImprint.hashAlgorithm")?;
    let mut algorithm = DerReader::new(algorithm);
    let algorithm_oid = algorithm.expect_tlv(0x06, "hashAlgorithm.algorithm")?;
    if algorithm_oid != SHA256_OID_CONTENT {
        return Err(SignerError::Timestamp(
            "timestamp token does not use SHA-256".to_string(),
        ));
    }
    let digest = imprint_reader.expect_tlv(0x04, "messageImprint.hashedMessage")?;
    imprint_reader.finish()?;
    if digest.len() != 32 {
        return Err(SignerError::Timestamp(format!(
            "timestamp token digest is {} bytes, expected 32",
            digest.len()
        )));
    }
    let serial_number = info.expect_tlv(0x02, "TSTInfo.serialNumber")?;
    let serial_number = hex::encode(serial_number);
    let gen_time = info.expect_tlv(0x18, "TSTInfo.genTime")?;
    let gen_time = normalize_generalized_time(gen_time)?;

    let mut nonce = None;
    while !info.is_empty() {
        let tlv = info.read_tlv()?;
        match tlv.tag {
            // accuracy, tsa, extensions: not needed for binding checks.
            0x01 | 0x30 | 0xa0 | 0xa1 => {}
            0x02 => nonce = Some(der_u64(tlv.content)?),
            _ => {}
        }
    }

    Ok(TstInfo {
        policy,
        imprint: digest.to_vec(),
        serial_number,
        gen_time,
        nonce,
    })
}

fn normalize_generalized_time(value: &[u8]) -> Result<String> {
    let text = std::str::from_utf8(value)
        .map_err(|_| SignerError::Timestamp("genTime is not ASCII".to_string()))?;
    let body = text
        .strip_suffix('Z')
        .ok_or_else(|| SignerError::Timestamp("genTime is not UTC".to_string()))?;
    if body.len() < 14 || !body.as_bytes()[..14].iter().all(u8::is_ascii_digit) {
        return Err(SignerError::Timestamp(
            "genTime is not a valid GeneralizedTime".to_string(),
        ));
    }
    let fraction = &body[14..];
    if !fraction.is_empty()
        && !(fraction.starts_with('.') && fraction[1..].bytes().all(|byte| byte.is_ascii_digit()))
    {
        return Err(SignerError::Timestamp(
            "genTime has an invalid fractional part".to_string(),
        ));
    }
    Ok(format!(
        "{}-{}-{}T{}:{}:{}{}Z",
        &body[0..4],
        &body[4..6],
        &body[6..8],
        &body[8..10],
        &body[10..12],
        &body[12..14],
        fraction
    ))
}

fn decode_oid(content: &[u8]) -> Result<String> {
    if content.is_empty() {
        return Err(SignerError::Timestamp("empty OID".to_string()));
    }
    let first = content[0];
    let mut parts = vec![(first / 40) as u64, (first % 40) as u64];
    let mut value = 0u64;
    let mut open = false;
    for byte in &content[1..] {
        value = value
            .checked_shl(7)
            .and_then(|value| value.checked_add((byte & 0x7f) as u64))
            .ok_or_else(|| SignerError::Timestamp("OID component overflow".to_string()))?;
        open = byte & 0x80 != 0;
        if !open {
            parts.push(value);
            value = 0;
        }
    }
    if open {
        return Err(SignerError::Timestamp(
            "truncated OID component".to_string(),
        ));
    }
    Ok(parts
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join("."))
}

fn der_sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut content = Vec::new();
    for part in parts {
        content.extend_from_slice(part);
    }
    der(0x30, &content)
}

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der(0x04, bytes)
}

fn der_boolean(value: bool) -> Vec<u8> {
    der(0x01, &[if value { 0xff } else { 0x00 }])
}

fn der_integer_u64(value: u64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let mut start = 0;
    while start < 7 && bytes[start] == 0 {
        start += 1;
    }
    let mut content = bytes[start..].to_vec();
    if content[0] & 0x80 != 0 {
        content.insert(0, 0);
    }
    der(0x02, &content)
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = (len as u32).to_be_bytes();
        let start = bytes.iter().position(|byte| *byte != 0).unwrap_or(3);
        out.push(0x80 | (bytes.len() - start) as u8);
        out.extend_from_slice(&bytes[start..]);
    }
    out.extend_from_slice(content);
    out
}

fn der_u64(content: &[u8]) -> Result<u64> {
    let mut bytes = content;
    while bytes.len() > 1 && bytes[0] == 0 {
        bytes = &bytes[1..];
    }
    if bytes.is_empty() || bytes.len() > 8 {
        return Err(SignerError::Timestamp(
            "DER INTEGER does not fit in u64".to_string(),
        ));
    }
    let mut value = 0u64;
    for byte in bytes {
        value = (value << 8) | u64::from(*byte);
    }
    Ok(value)
}

struct Tlv<'a> {
    tag: u8,
    content: &'a [u8],
    raw: &'a [u8],
}

struct DerReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos == self.bytes.len()
    }

    fn read_tlv(&mut self) -> Result<Tlv<'a>> {
        let start = self.pos;
        let tag = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| SignerError::Timestamp("truncated DER tag".to_string()))?;
        if tag & 0x1f == 0x1f {
            return Err(SignerError::Timestamp(
                "high-tag-number DER is not supported".to_string(),
            ));
        }
        self.pos += 1;
        let first = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| SignerError::Timestamp("truncated DER length".to_string()))?;
        self.pos += 1;
        let len = if first & 0x80 == 0 {
            first as usize
        } else {
            let count = (first & 0x7f) as usize;
            if count == 0 {
                return Err(SignerError::Timestamp(
                    "indefinite DER length is not allowed".to_string(),
                ));
            }
            if count > 4 {
                return Err(SignerError::Timestamp(
                    "DER length is too large".to_string(),
                ));
            }
            let mut len = 0usize;
            for _ in 0..count {
                let byte = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| SignerError::Timestamp("truncated DER length".to_string()))?;
                self.pos += 1;
                len = (len << 8) | byte as usize;
            }
            len
        };
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| SignerError::Timestamp("DER length overflow".to_string()))?;
        if end > self.bytes.len() {
            return Err(SignerError::Timestamp(
                "DER value extends past the input".to_string(),
            ));
        }
        let content = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(Tlv {
            tag,
            content,
            raw: &self.bytes[start..end],
        })
    }

    fn expect_tlv(&mut self, tag: u8, what: &str) -> Result<&'a [u8]> {
        let tlv = self.read_tlv()?;
        if tlv.tag != tag {
            return Err(SignerError::Timestamp(format!(
                "{what} has tag 0x{:02x}, expected 0x{tag:02x}",
                tlv.tag
            )));
        }
        Ok(tlv.content)
    }

    fn finish(&self) -> Result<()> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(SignerError::Timestamp(
                "trailing bytes after DER value".to_string(),
            ))
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        der(tag, content)
    }

    fn test_tst_info(imprint: &[u8; 32], nonce: u64) -> Vec<u8> {
        let policy = tlv(
            0x06,
            &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xeb, 0x49, 0x01, 0x01],
        );
        let message_imprint = der_sequence(&[
            SHA256_ALGORITHM_IDENTIFIER.to_vec(),
            der_octet_string(imprint),
        ]);
        let body = [
            der_integer_u64(1),
            policy,
            message_imprint,
            der_integer_u64(7),
            tlv(0x18, b"20261204120000Z"),
            der_integer_u64(nonce),
        ];
        der_sequence(&body)
    }

    pub(crate) fn test_reply(imprint: &[u8; 32], nonce: u64, status: u8) -> Vec<u8> {
        let tst_info = test_tst_info(imprint, nonce);
        let econtent = der_sequence(&[
            tlv(0x06, TSTINFO_OID_CONTENT),
            tlv(0xa0, &der_octet_string(&tst_info)),
        ]);
        let signed_data =
            der_sequence(&[der_integer_u64(3), tlv(0x31, &[]), econtent, tlv(0x31, &[])]);
        let token = der_sequence(&[
            tlv(
                0x06,
                &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02],
            ),
            tlv(0xa0, &signed_data),
        ]);
        let status_info = der_sequence(&[der_integer_u64(status as u64)]);
        if status == 2 {
            der_sequence(&[status_info])
        } else {
            der_sequence(&[status_info, token])
        }
    }

    pub(crate) fn test_metadata(reply: &[u8], imprint: &[u8; 32], nonce: u64) -> TimestampMetadata {
        build_metadata(
            "http://127.0.0.1/tsa",
            b"request",
            reply,
            imprint,
            nonce,
            TIMESTAMP_REPLY_CONTENT_TYPE.to_string(),
        )
        .expect("timestamp metadata")
    }

    #[test]
    fn request_has_sha256_imprint_nonce_and_cert_req() {
        let imprint = [7u8; 32];
        let request = build_timestamp_request(&imprint, 0x0102030405060708);
        assert_eq!(request[0], 0x30);
        assert!(request
            .windows(3)
            .any(|window| window == [0x02, 0x01, 0x01].as_slice()));
        assert!(request
            .windows(SHA256_OID_CONTENT.len())
            .any(|window| window == SHA256_OID_CONTENT));
        assert!(request
            .windows(32)
            .any(|window| window == imprint.as_slice()));
        assert!(request
            .windows(8)
            .any(|window| window == [1u8, 2, 3, 4, 5, 6, 7, 8].as_slice()));
        assert!(request
            .windows(3)
            .any(|window| window == [0x01, 0x01, 0xff].as_slice()));
    }

    #[test]
    fn parses_granted_reply_and_binds_imprint_and_nonce() {
        let imprint = [9u8; 32];
        let reply = test_reply(&imprint, 42, 0);
        let parsed = verify_timestamp_reply(&reply, &imprint, Some(42)).expect("reply");
        assert!(parsed.granted());
        assert_eq!(parsed.status, 0);
        let info = parsed.tst_info.as_ref().expect("TSTInfo");
        assert_eq!(info.imprint, imprint);
        assert_eq!(info.nonce, Some(42));
        assert_eq!(info.gen_time, "2026-12-04T12:00:00Z");
        assert_eq!(info.policy, "1.3.6.1.4.1.13769.1.1");
        assert_eq!(info.serial_number, "07");
    }

    #[test]
    fn rejects_wrong_imprint_and_nonce() {
        let imprint = [9u8; 32];
        let reply = test_reply(&imprint, 42, 0);
        assert!(verify_timestamp_reply(&reply, &[8u8; 32], Some(42)).is_err());
        assert!(verify_timestamp_reply(&reply, &imprint, Some(43)).is_err());
    }

    #[test]
    fn rejects_rejection_status_without_token() {
        let imprint = [9u8; 32];
        let reply = test_reply(&imprint, 42, 2);
        let parsed = parse_timestamp_reply(&reply).expect("reply");
        assert!(!parsed.granted());
        assert!(parsed.token.is_none());
        assert!(verify_timestamp_reply(&reply, &imprint, Some(42)).is_err());
    }

    #[test]
    fn rejects_trailing_and_indefinite_der() {
        let imprint = [9u8; 32];
        let mut reply = test_reply(&imprint, 42, 0);
        reply.push(0);
        assert!(parse_timestamp_reply(&reply).is_err());
        assert!(parse_timestamp_reply(&[0x30, 0x80, 0x00, 0x00]).is_err());
    }

    #[test]
    fn accepts_https_and_loopback_http_only() {
        assert!(validate_tsa_url("https://tsa.example.com").is_ok());
        assert!(validate_tsa_url("http://127.0.0.1:8318").is_ok());
        assert!(validate_tsa_url("http://tsa.example.com").is_err());
        assert!(validate_tsa_url("ftp://tsa.example.com").is_err());
        assert!(validate_tsa_url("https://user:secret@tsa.example.com").is_err());
    }

    #[tokio::test]
    async fn posts_query_and_records_metadata_over_http() {
        use axum::body::Bytes;
        use axum::http::{header, HeaderMap};
        use axum::routing::post;
        use axum::Router;
        use std::sync::{Arc, Mutex};

        struct SeenRequest {
            body: Vec<u8>,
            content_type: String,
        }

        let data = [3u8; 32];
        let imprint: [u8; 32] = Sha256::digest(data).into();
        let seen: Arc<Mutex<Option<SeenRequest>>> = Arc::new(Mutex::new(None));
        let state = seen.clone();
        let app = Router::new().route(
            "/",
            post(move |headers: HeaderMap, body: Bytes| {
                let state = state.clone();
                async move {
                    let content_type = headers
                        .get(header::CONTENT_TYPE)
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or_default()
                        .to_string();
                    *state.lock().expect("state") = Some(SeenRequest {
                        body: body.to_vec(),
                        content_type,
                    });
                    (
                        [(header::CONTENT_TYPE, TIMESTAMP_REPLY_CONTENT_TYPE)],
                        test_reply(&imprint, 42, 0),
                    )
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock TSA");
        let addr = listener.local_addr().expect("mock TSA addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = TimestampClient::new(&format!("http://{addr}/"), Duration::from_secs(5))
            .expect("client");
        let outcome = client
            .stamp_with_nonce(&data, 42)
            .await
            .expect("timestamp outcome");
        assert!(outcome.metadata.granted);
        assert_eq!(outcome.metadata.message_imprint, hex::encode(imprint));
        assert_eq!(outcome.metadata.nonce, "000000000000002a");
        assert!(outcome.metadata.token_imprint_matches);
        assert!(outcome.metadata.token_nonce_matches);
        assert_eq!(
            outcome.metadata.token_gen_time.as_deref(),
            Some("2026-12-04T12:00:00Z")
        );
        assert!(!outcome.reply.is_empty());

        let seen = seen.lock().expect("state").take().expect("request");
        assert_eq!(seen.content_type, TIMESTAMP_QUERY_CONTENT_TYPE);
        assert!(seen
            .body
            .windows(32)
            .any(|window| window == imprint.as_slice()));
    }

    #[tokio::test]
    async fn does_not_follow_tsa_redirects() {
        use axum::http::{header, StatusCode};
        use axum::routing::post;
        use axum::Router;

        let app = Router::new().route(
            "/",
            post(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "/reply")],
                    "redirect",
                )
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock TSA");
        let addr = listener.local_addr().expect("mock TSA addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = TimestampClient::new(&format!("http://{addr}/"), Duration::from_secs(5))
            .expect("client");
        let error = client
            .stamp_with_nonce(b"redirected", 7)
            .await
            .expect_err("redirects must not be followed");
        assert!(error.to_string().contains("HTTP 302"), "{error}");
    }
}
