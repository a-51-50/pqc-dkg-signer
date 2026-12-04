//! DKG-native lookup of wallet-signed key bindings and revocations.
//!
//! The local trust store is a cache; this module fetches the authoritative
//! artifacts from the DKG shared-memory graph through the same proxy used for
//! publishing. A fetched artifact is only returned after its wallet signature
//! and internal key binding verify.

use crate::binding::{
    key_binding_subject, key_revocation_subject, PqcKeyBinding, PqcKeyRevocation,
};
use crate::error::{Result, SignerError};
use serde_json::{json, Value};
use std::time::Duration;
use url::Url;
use zeroize::Zeroizing;

const DKG_NS: &str = "http://dkg.io/ontology/";
const SHARED_MEMORY_SUFFIX: &str = "_shared_memory";

#[derive(Clone)]
pub struct RemoteConfig {
    pub base_url: Url,
    pub proxy_token: Option<Zeroizing<String>>,
    pub timeout: Duration,
}

impl std::fmt::Debug for RemoteConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteConfig")
            .field("base_url", &self.base_url.as_str())
            .field(
                "proxy_token",
                &self.proxy_token.as_ref().map(|_| "<redacted>"),
            )
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// Fetches and verifies the key binding for `keyId` from the context graph's
/// shared-memory layer.
pub async fn fetch_key_binding(
    config: &RemoteConfig,
    context_graph_id: &str,
    key_id: &str,
) -> Result<PqcKeyBinding> {
    validate_key_id(key_id)?;
    let subject = key_binding_subject(key_id);
    let quads = query_quads(
        config,
        context_graph_id,
        &format!("SELECT ?p ?o WHERE {{ <{subject}> ?p ?o }}"),
    )
    .await?;
    let predicate = format!("{DKG_NS}pqcKeyBinding");
    let literal = quads
        .iter()
        .find(|(predicate_iri, _)| predicate_iri == &predicate)
        .map(|(_, object)| literal_value(object))
        .transpose()?
        .ok_or_else(|| {
            SignerError::Dkg(format!(
                "no pqcKeyBinding for {key_id} in context graph {context_graph_id}"
            ))
        })?;
    let binding: PqcKeyBinding = serde_json::from_str(&literal)?;
    binding.validate_signed()?;
    if !binding.key_id.eq_ignore_ascii_case(key_id) {
        return Err(SignerError::Dkg(
            "DKG returned a key binding for a different keyId".to_string(),
        ));
    }
    Ok(binding)
}

/// Fetches the latest signed revocation for `keyId`, if one was published.
pub async fn fetch_key_revocation(
    config: &RemoteConfig,
    context_graph_id: &str,
    key_id: &str,
) -> Result<Option<PqcKeyRevocation>> {
    validate_key_id(key_id)?;
    let subject = key_revocation_subject(key_id);
    let quads = query_quads(
        config,
        context_graph_id,
        &format!("SELECT ?p ?o WHERE {{ <{subject}> ?p ?o }}"),
    )
    .await?;
    let predicate = format!("{DKG_NS}pqcKeyRevocation");
    let Some(literal) = quads
        .iter()
        .find(|(predicate_iri, _)| predicate_iri == &predicate)
        .map(|(_, object)| literal_value(object))
        .transpose()?
    else {
        return Ok(None);
    };
    let revocation: PqcKeyRevocation = serde_json::from_str(&literal)?;
    revocation.validate_signed()?;
    if !revocation.key_id.eq_ignore_ascii_case(key_id) {
        return Err(SignerError::Dkg(
            "DKG returned a revocation for a different keyId".to_string(),
        ));
    }
    Ok(Some(revocation))
}

async fn query_quads(
    config: &RemoteConfig,
    context_graph_id: &str,
    sparql: &str,
) -> Result<Vec<(String, String)>> {
    let context_graph_id = context_graph_id.trim();
    if context_graph_id.is_empty() || context_graph_id.len() > 512 {
        return Err(SignerError::Dkg(
            "contextGraphId must be 1..=512 characters".to_string(),
        ));
    }
    if sparql.len() > 64 * 1024 {
        return Err(SignerError::Dkg("SPARQL query is too large".to_string()));
    }
    let base = config.base_url.as_str().trim_end_matches('/');
    let url = format!("{base}/api/query");
    let client = reqwest::Client::builder()
        .timeout(config.timeout)
        .build()
        .map_err(|error| SignerError::Dkg(format!("HTTP client: {error}")))?;
    let mut request = client.post(&url).json(&json!({
        "sparql": sparql,
        "contextGraphId": context_graph_id,
        "graphSuffix": SHARED_MEMORY_SUFFIX,
    }));
    if let Some(token) = &config.proxy_token {
        request = request.header("x-pqc-proxy-token", token.as_str());
    }
    let response = request
        .send()
        .await
        .map_err(|error| SignerError::Dkg(format!("POST {url}: {error}")))?;
    let status = response.status();
    let text = response
        .text()
        .await
        .map_err(|error| SignerError::Dkg(format!("POST {url}: body: {error}")))?;
    if !status.is_success() {
        let detail = text.chars().take(512).collect::<String>();
        return Err(SignerError::Dkg(format!(
            "POST {url} returned {status}: {detail}"
        )));
    }
    let body: Value = serde_json::from_str(&text)?;
    parse_quads(&body)
}

fn parse_quads(body: &Value) -> Result<Vec<(String, String)>> {
    let bindings = body
        .get("bindings")
        .or_else(|| body.pointer("/result/bindings"))
        .or_else(|| body.pointer("/results/bindings"))
        .and_then(Value::as_array)
        .ok_or_else(|| SignerError::Dkg("DKG query returned no bindings array".to_string()))?;
    let mut quads = Vec::with_capacity(bindings.len());
    for row in bindings {
        let predicate = row.get("p").and_then(term_value);
        let object = row.get("o").and_then(term_value);
        match (predicate, object) {
            (Some(predicate), Some(object)) => {
                quads.push((predicate.to_string(), object.to_string()));
            }
            _ => {
                return Err(SignerError::Dkg(
                    "DKG query binding is missing p/o".to_string(),
                ))
            }
        }
    }
    Ok(quads)
}

fn term_value(value: &Value) -> Option<&str> {
    value
        .as_str()
        .or_else(|| value.get("value").and_then(Value::as_str))
}

/// Extracts the lexical value of an RDF literal such as `"..."` or
/// `"..."^^<datatype>`, decoding JSON escapes.
fn literal_value(term: &str) -> Result<String> {
    let term = term.trim();
    if !term.starts_with('"') {
        return Err(SignerError::Dkg(format!(
            "DKG object is not an RDF literal: {}",
            term.chars().take(80).collect::<String>()
        )));
    }
    let mut escaped = false;
    for (index, character) in term.char_indices().skip(1) {
        if escaped {
            escaped = false;
            continue;
        }
        match character {
            '\\' => escaped = true,
            '"' => {
                return serde_json::from_str(&term[..=index])
                    .map_err(|error| SignerError::Dkg(format!("RDF literal decoding: {error}")))
            }
            _ => {}
        }
    }
    Err(SignerError::Dkg(
        "RDF literal is not terminated".to_string(),
    ))
}

fn validate_key_id(key_id: &str) -> Result<()> {
    let Some(hash) = key_id.strip_prefix("sha256:") else {
        return Err(SignerError::Dkg(
            "keyId must be sha256:<64 hex>".to_string(),
        ));
    };
    if hash.len() != 64 || !hash.chars().all(|character| character.is_ascii_hexdigit()) {
        return Err(SignerError::Dkg(
            "keyId must be sha256:<64 hex>".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_and_structured_sparql_bindings() {
        let plain = json!({
            "result": {
                "type": "bindings",
                "bindings": [{"p": "http://dkg.io/ontology/pqcKeyBinding", "o": "\"{\\\"a\\\":1}\""}]
            }
        });
        let quads = parse_quads(&plain).unwrap();
        assert_eq!(quads[0].0, "http://dkg.io/ontology/pqcKeyBinding");
        assert_eq!(literal_value(&quads[0].1).unwrap(), "{\"a\":1}");

        let structured = json!({
            "head": {"vars": ["p", "o"]},
            "results": {"bindings": [{
                "p": {"type": "uri", "value": "http://dkg.io/ontology/pqcKeyBinding"},
                "o": {"type": "literal", "value": "\"{\\\"b\\\":2}\""}
            }]}
        });
        let quads = parse_quads(&structured).unwrap();
        assert_eq!(quads[0].0, "http://dkg.io/ontology/pqcKeyBinding");
        assert_eq!(literal_value(&quads[0].1).unwrap(), "{\"b\":2}");
    }

    #[test]
    fn rejects_unsafe_key_ids() {
        assert!(validate_key_id("sha256:abc").is_err());
        assert!(validate_key_id("urn:evil> ?s ?p ?o").is_err());
        assert!(validate_key_id(&format!("sha256:{}", "aa".repeat(32))).is_ok());
    }
}
