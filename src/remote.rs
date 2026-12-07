//! DKG-native lookup of wallet-signed key bindings and revocations.
//!
//! The local trust store is a cache; this module fetches the authoritative
//! artifacts from the DKG shared-memory graph through the same proxy used for
//! publishing. A fetched artifact is only returned after its wallet signature
//! and internal key binding verify.

use crate::binding::{
    key_binding_subject, key_revocation_subject, PqcKeyBinding, PqcKeyRevocation,
};
use crate::dkg_verify::DkgQuadTerms;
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
    /// Bearer token for direct DKG API access (local/test operators).
    pub dkg_token: Option<Zeroizing<String>>,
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
            .field("dkg_token", &self.dkg_token.as_ref().map(|_| "<redacted>"))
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
    let mut revocations = Vec::new();
    for (predicate_iri, object) in &quads {
        if predicate_iri != &predicate {
            continue;
        }
        let literal = literal_value(object)?;
        let revocation: PqcKeyRevocation = serde_json::from_str(&literal)?;
        revocation.validate_signed()?;
        if !revocation.key_id.eq_ignore_ascii_case(key_id) {
            return Err(SignerError::Dkg(
                "DKG returned a revocation for a different keyId".to_string(),
            ));
        }
        revocations.push(revocation);
    }
    if revocations.is_empty() {
        return Ok(None);
    }
    let mut by_time = Vec::with_capacity(revocations.len());
    for revocation in revocations {
        by_time.push((revocation.revoked_at_time()?, revocation));
    }
    by_time.sort_by_key(|(revoked_at, _)| *revoked_at);
    Ok(by_time.pop().map(|(_, revocation)| revocation))
}

async fn query_quads(
    config: &RemoteConfig,
    context_graph_id: &str,
    sparql: &str,
) -> Result<Vec<(String, String)>> {
    let body = query_dkg(config, context_graph_id, sparql, Some(SHARED_MEMORY_SUFFIX)).await?;
    parse_quads(&body)
}

fn validate_iri_fragment(value: &str, field: &str) -> Result<()> {
    if value.is_empty()
        || value.chars().any(|character| {
            character.is_control()
                || character.is_whitespace()
                || matches!(
                    character,
                    '<' | '>' | '"' | '{' | '}' | '\\' | '|' | '^' | '`'
                )
        })
    {
        return Err(SignerError::Dkg(format!(
            "{field} contains unsafe IRI characters"
        )));
    }
    Ok(())
}

async fn query_dkg(
    config: &RemoteConfig,
    context_graph_id: &str,
    sparql: &str,
    graph_suffix: Option<&str>,
) -> Result<Value> {
    let context_graph_id = context_graph_id.trim();
    if context_graph_id.is_empty() || context_graph_id.len() > 512 {
        return Err(SignerError::Dkg(
            "contextGraphId must be 1..=512 characters".to_string(),
        ));
    }
    validate_iri_fragment(context_graph_id, "contextGraphId")?;
    if sparql.len() > 64 * 1024 {
        return Err(SignerError::Dkg("SPARQL query is too large".to_string()));
    }
    let base = config.base_url.as_str().trim_end_matches('/');
    let url = format!("{base}/api/query");
    let client = crate::http_client::build_proxy_http_client(config.timeout)?;
    let mut payload = json!({
        "sparql": sparql,
        "contextGraphId": context_graph_id,
    });
    if let Some(suffix) = graph_suffix {
        payload["graphSuffix"] = json!(suffix);
    }
    let mut request = client.post(&url).json(&payload);
    if let Some(token) = &config.dkg_token {
        request = request.header("authorization", format!("Bearer {}", token.as_str()));
    } else if let Some(token) = &config.proxy_token {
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
    Ok(serde_json::from_str(&text)?)
}

async fn fetch_assertion_graph(
    config: &RemoteConfig,
    context_graph_id: &str,
    ual: &str,
) -> Result<Option<String>> {
    let base = config.base_url.as_str().trim_end_matches('/');
    let identifier: String = url::form_urlencoded::byte_serialize(ual.as_bytes()).collect();
    let context_graph: String =
        url::form_urlencoded::byte_serialize(context_graph_id.as_bytes()).collect();
    let url = format!("{base}/api/knowledge-assets/{identifier}?contextGraphId={context_graph}");
    let Some(body) = http_get_json(config, &url, true).await? else {
        return Ok(None);
    };
    body.get("assertionGraph")
        .and_then(Value::as_str)
        .map(str::to_string)
        .map(Some)
        .ok_or_else(|| {
            SignerError::Dkg(format!(
                "DKG metadata for {ual} has no assertionGraph (state={})",
                body.get("state")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
            ))
        })
}

async fn http_get_json(
    config: &RemoteConfig,
    url: &str,
    allow_not_found: bool,
) -> Result<Option<Value>> {
    let client = crate::http_client::build_proxy_http_client(config.timeout)?;
    let mut request = client.get(url);
    if let Some(token) = &config.dkg_token {
        request = request.header("authorization", format!("Bearer {}", token.as_str()));
    } else if let Some(token) = &config.proxy_token {
        request = request.header("x-pqc-proxy-token", token.as_str());
    }
    let response = request
        .send()
        .await
        .map_err(|error| SignerError::Dkg(format!("GET {url}: {error}")))?;
    let status = response.status();
    let text = response
        .text()
        .await
        .map_err(|error| SignerError::Dkg(format!("GET {url}: body: {error}")))?;
    if status.as_u16() == 404 && allow_not_found {
        return Ok(None);
    }
    if !status.is_success() {
        let detail = text.chars().take(512).collect::<String>();
        return Err(SignerError::Dkg(format!(
            "GET {url} returned {status}: {detail}"
        )));
    }
    Ok(Some(serde_json::from_str(&text)?))
}

/// Fetches every public quad of one published KA from its assertion graph. The
/// graph is resolved from the DKG metadata (`assertionGraph`); when a replica
/// has synced the VM data but not that metadata, the V10 `_verifiable_memory`
/// graph is derived from the seal fields instead.
pub async fn fetch_ka_quads(
    config: &RemoteConfig,
    context_graph_id: &str,
    author_address: &str,
    chain_id: u64,
    ka_number: u128,
) -> Result<Vec<DkgQuadTerms>> {
    let author = crate::types::normalize_address(author_address, "authorAddress")?;
    let ual = format!("did:dkg:{chain_id}/{author}/{ka_number}");
    let graph = match fetch_assertion_graph(config, context_graph_id, &ual).await? {
        Some(graph) => graph,
        None => {
            // A replica that synced the anchored VM data but not the KA
            // lifecycle metadata can still serve the V10 assertion graph; its
            // name is derived from the seal fields, and the recomputed root
            // makes the answer self-verifying.
            format!(
                "did:dkg:context-graph:{context_graph_id}/_verifiable_memory/{author}/{ka_number}"
            )
        }
    };
    validate_iri_fragment(&graph, "assertionGraph")?;
    let sparql = format!("SELECT ?s ?p ?o WHERE {{ GRAPH <{graph}> {{ ?s ?p ?o }} }}");
    let body = query_dkg(config, context_graph_id, &sparql, None).await?;
    let bindings = extract_bindings(&body)?;
    let mut quads = Vec::with_capacity(bindings.len());
    for row in bindings {
        let subject = row
            .get("s")
            .and_then(term_to_ntriples)
            .ok_or_else(|| SignerError::Dkg("KA quad is missing subject".to_string()))?;
        let predicate = row
            .get("p")
            .and_then(term_to_ntriples)
            .ok_or_else(|| SignerError::Dkg("KA quad is missing predicate".to_string()))?;
        let object = row
            .get("o")
            .and_then(term_to_ntriples)
            .ok_or_else(|| SignerError::Dkg("KA quad is missing object".to_string()))?;
        quads.push(DkgQuadTerms {
            subject,
            predicate,
            object,
        });
    }
    if quads.is_empty() {
        return Err(SignerError::Dkg(format!(
            "no quads found for KA {ka_number} in graph {graph}"
        )));
    }
    Ok(quads)
}

/// Fetches the compact EIP-712 author signature from the assertion's `_meta`
/// seal quads. Returns `(r, vs)` hex strings.
pub async fn fetch_author_signature(
    config: &RemoteConfig,
    context_graph_id: &str,
    author_address: &str,
    ka_name: &str,
) -> Result<(String, String)> {
    crate::types::normalize_address(author_address, "authorAddress")?;
    // The DKG _meta subject preserves the checksummed author casing; only the
    // canonical lowercase form is used for UAL/SWM graph names.
    if ka_name.is_empty() || ka_name.len() > 256 {
        return Err(SignerError::Dkg(
            "kaName must be 1..=256 characters".to_string(),
        ));
    }
    validate_iri_fragment(ka_name, "kaName")?;
    let assertion =
        format!("did:dkg:context-graph:{context_graph_id}/assertion/{author_address}/{ka_name}");
    let meta_graph = format!("did:dkg:context-graph:{context_graph_id}/_meta");
    let sparql = format!("SELECT ?p ?o WHERE {{ GRAPH <{meta_graph}> {{ <{assertion}> ?p ?o }} }}");
    let body = query_dkg(config, context_graph_id, &sparql, None).await?;
    let mut quads = parse_quads(&body)?;
    if quads.is_empty() {
        // Bundles normalize the author to lowercase, while DKG `_meta`
        // subjects preserve EIP-55 checksum casing. Retry with a
        // case-insensitive subject match so the default publisher path works.
        let lower_assertion = assertion.to_lowercase();
        let escaped = lower_assertion.replace('\\', "\\\\").replace('"', "\\\"");
        let fallback = format!(
            "SELECT ?p ?o WHERE {{ GRAPH <{meta_graph}> {{ ?s ?p ?o . \
             FILTER(LCASE(STR(?s)) = \"{escaped}\") }} }}"
        );
        let body = query_dkg(config, context_graph_id, &fallback, None).await?;
        quads = parse_quads(&body)?;
    }
    let find = |suffix: &str| {
        quads
            .iter()
            .find(|(predicate, _)| predicate.ends_with(suffix))
            .map(|(_, object)| literal_value(object))
            .transpose()
    };
    let r = find("/authorAttestationR")?
        .ok_or_else(|| SignerError::Dkg("DKG _meta seal has no authorAttestationR".to_string()))?;
    let vs = find("/authorAttestationVS")?
        .ok_or_else(|| SignerError::Dkg("DKG _meta seal has no authorAttestationVS".to_string()))?;
    let with_prefix = |value: String| {
        if value.starts_with("0x") || value.starts_with("0X") {
            value
        } else {
            format!("0x{value}")
        }
    };
    Ok((with_prefix(r), with_prefix(vs)))
}

/// The low 96 bits of the packed `reservedKaId`, i.e. the KA number whose SWM
/// graph name is `<author>/<kaNumber>`.
pub fn ka_number_from_reserved(reserved_ka_id: &str) -> Result<u128> {
    crate::types::validate_decimal(reserved_ka_id, "reservedKaId")?;
    let mask = (1u128 << 96) - 1;
    let mut value = 0u128;
    for character in reserved_ka_id.chars() {
        let digit = character
            .to_digit(10)
            .ok_or_else(|| SignerError::Dkg("reservedKaId is not decimal".to_string()))?
            as u128;
        value = (value.saturating_mul(10).saturating_add(digit)) & mask;
    }
    Ok(value)
}

fn extract_bindings(body: &Value) -> Result<&Vec<Value>> {
    body.get("bindings")
        .or_else(|| body.pointer("/result/bindings"))
        .or_else(|| body.pointer("/results/bindings"))
        .and_then(Value::as_array)
        .ok_or_else(|| SignerError::Dkg("DKG query returned no bindings array".to_string()))
}

fn parse_quads(body: &Value) -> Result<Vec<(String, String)>> {
    let bindings = extract_bindings(body)?;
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

fn term_to_ntriples(term: &Value) -> Option<String> {
    let value = term_value(term)?;
    let kind = term.get("type").and_then(Value::as_str).unwrap_or("");
    if kind == "uri" {
        return Some(format!("<{value}>"));
    }
    if kind == "bnode" {
        return Some(format!("_:{value}"));
    }
    if kind == "literal" || kind == "typed-literal" || term.get("datatype").is_some() {
        let escaped = value
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
            .replace('\r', "\\r");
        if let Some(language) = term.get("xml:lang").or_else(|| term.get("lang")) {
            if let Some(language) = language.as_str() {
                return Some(format!("\"{escaped}\"@{language}"));
            }
        }
        if let Some(datatype) = term.get("datatype").and_then(Value::as_str) {
            if datatype != "http://www.w3.org/2001/XMLSchema#string" {
                return Some(format!("\"{escaped}\"^^<{datatype}>"));
            }
        }
        return Some(format!("\"{escaped}\""));
    }
    // Plain string rows from a non-standard endpoint: keep already formatted
    // terms and wrap bare IRIs.
    if value.starts_with('"') || value.starts_with('<') || value.starts_with("_:") {
        Some(value.to_string())
    } else {
        Some(format!("<{value}>"))
    }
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
    fn reserved_ka_id_low_96_bits_is_the_ka_number() {
        let live = "22860564109012503748279541991801267976130927324720960383030495877214674878476";
        assert_eq!(ka_number_from_reserved(live).unwrap(), 12);
        assert_eq!(ka_number_from_reserved("0").unwrap(), 0);
        assert_eq!(ka_number_from_reserved("96").unwrap(), 96);
    }

    #[test]
    fn formats_sparql_terms_as_ntriples() {
        assert_eq!(
            term_to_ntriples(&json!({"type": "uri", "value": "urn:a"})).unwrap(),
            "<urn:a>"
        );
        assert_eq!(
            term_to_ntriples(&json!({"type": "literal", "value": "say \"hi\""})).unwrap(),
            "\"say \\\"hi\\\"\""
        );
        assert_eq!(
            term_to_ntriples(&json!({
                "type": "literal",
                "value": "5",
                "datatype": "http://www.w3.org/2001/XMLSchema#integer"
            }))
            .unwrap(),
            "\"5\"^^<http://www.w3.org/2001/XMLSchema#integer>"
        );
    }

    #[tokio::test]
    async fn fetches_ka_quads_and_meta_signature() {
        use axum::extract::Path;
        use axum::routing::{get, post};
        use axum::{Json, Router};
        use std::time::Duration;
        use tokio::net::TcpListener;

        let app = Router::new()
            .route(
                "/api/knowledge-assets/{identifier}",
                get(|Path(_identifier): Path<String>| async move {
                    Json(json!({
                        "state": "promoted",
                        "assertionGraph": "did:dkg:context-graph:cg/_shared_memory/0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266/12"
                    }))
                }),
            )
            .route(
                "/api/query",
                post(|Json(body): Json<Value>| async move {
                    if body["sparql"].as_str().unwrap().contains("/_meta") {
                        Json(json!({
                            "result": {"bindings": [
                                {"p": "http://dkg.io/ontology/authorAttestationR", "o": "\"5c1d914884051b9539aee5dce56fa7b549c1c4e94f8db8def88dbba3e19bf568\"^^<http://www.w3.org/2001/XMLSchema#hexBinary>"},
                                {"p": "http://dkg.io/ontology/authorAttestationVS", "o": "\"f84f0ad3deb85e92d065a544d24044c3503270cca8d874a40d045c420fc5f3ca\"^^<http://www.w3.org/2001/XMLSchema#hexBinary>"}
                            ]}
                        }))
                    } else {
                        Json(json!({
                            "result": {"bindings": [
                                {"s": {"type": "uri", "value": "urn:a"}, "p": {"type": "uri", "value": "urn:p"}, "o": {"type": "literal", "value": "one"}}
                            ]}
                        }))
                    }
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let config = RemoteConfig {
            base_url: url::Url::parse(&format!("http://{addr}")).unwrap(),
            proxy_token: None,
            dkg_token: None,
            timeout: Duration::from_secs(5),
        };
        let quads = fetch_ka_quads(
            &config,
            "cg",
            "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
            31337,
            12,
        )
        .await
        .unwrap();
        assert_eq!(quads.len(), 1);
        assert_eq!(quads[0].object, "\"one\"");

        let (r, vs) = fetch_author_signature(
            &config,
            "cg",
            "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
            "ka-1",
        )
        .await
        .unwrap();
        assert!(r.starts_with("0x5c1d"));
        assert!(vs.starts_with("0xf84f"));
        server.abort();
    }

    #[tokio::test]
    async fn meta_query_keeps_checksum_author_and_uses_direct_bearer() {
        use axum::extract::State;
        use axum::http::HeaderMap;
        use axum::routing::post;
        use axum::{Json, Router};
        use std::sync::{Arc, Mutex};
        use std::time::Duration;
        use tokio::net::TcpListener;

        #[derive(Default)]
        struct Seen {
            authorization: Option<String>,
            proxy_token: Option<String>,
            sparql: String,
        }

        let seen = Arc::new(Mutex::new(Seen::default()));
        let app = Router::new()
            .route(
                "/api/query",
                post(
                    |State(seen): State<Arc<Mutex<Seen>>>,
                     headers: HeaderMap,
                     Json(body): Json<Value>| async move {
                        {
                            let mut seen = seen.lock().unwrap();
                            seen.authorization = headers
                                .get("authorization")
                                .and_then(|value| value.to_str().ok())
                                .map(str::to_string);
                            seen.proxy_token = headers
                                .get("x-pqc-proxy-token")
                                .and_then(|value| value.to_str().ok())
                                .map(str::to_string);
                            seen.sparql = body["sparql"].as_str().unwrap_or_default().to_string();
                        }
                        Json(json!({
                            "result": {"bindings": [
                                {"p": "http://dkg.io/ontology/authorAttestationR", "o": "\"5c1d914884051b9539aee5dce56fa7b549c1c4e94f8db8def88dbba3e19bf568\"^^<http://www.w3.org/2001/XMLSchema#hexBinary>"},
                                {"p": "http://dkg.io/ontology/authorAttestationVS", "o": "\"f84f0ad3deb85e92d065a544d24044c3503270cca8d874a40d045c420fc5f3ca\"^^<http://www.w3.org/2001/XMLSchema#hexBinary>"}
                            ]}
                        }))
                    },
                ),
            )
            .with_state(Arc::clone(&seen));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let checksum_author = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";

        let direct = RemoteConfig {
            base_url: url::Url::parse(&format!("http://{addr}")).unwrap(),
            proxy_token: None,
            dkg_token: Some(Zeroizing::new("live-token".to_string())),
            timeout: Duration::from_secs(5),
        };
        let (r, vs) = fetch_author_signature(&direct, "cg", checksum_author, "ka-1")
            .await
            .unwrap();
        assert!(r.starts_with("0x5c1d"));
        assert!(vs.starts_with("0xf84f"));

        {
            let seen = seen.lock().unwrap();
            // Direct DKG access must send Authorization: Bearer and must not
            // leak the proxy header.
            assert_eq!(seen.authorization.as_deref(), Some("Bearer live-token"));
            assert_eq!(seen.proxy_token, None);
            // The _meta subject preserves the EIP-55 checksum casing; only the
            // UAL/SWM graph names use the lowercase address.
            assert!(
                seen.sparql.contains(checksum_author),
                "sparql lost checksum casing: {}",
                seen.sparql
            );
            assert!(!seen.sparql.contains(&checksum_author.to_lowercase()));
        }

        let proxy = RemoteConfig {
            base_url: url::Url::parse(&format!("http://{addr}")).unwrap(),
            proxy_token: Some(Zeroizing::new("proxy-token".to_string())),
            dkg_token: None,
            timeout: Duration::from_secs(5),
        };
        fetch_author_signature(&proxy, "cg", checksum_author, "ka-1")
            .await
            .unwrap();
        {
            let seen = seen.lock().unwrap();
            assert_eq!(seen.authorization, None);
            assert_eq!(seen.proxy_token.as_deref(), Some("proxy-token"));
        }
        server.abort();
    }

    #[tokio::test]
    async fn falls_back_to_vm_graph_when_ka_metadata_is_missing() {
        use axum::extract::State;
        use axum::http::StatusCode;
        use axum::routing::{get, post};
        use axum::{Json, Router};
        use std::sync::{Arc, Mutex};
        use std::time::Duration;
        use tokio::net::TcpListener;

        let seen = Arc::new(Mutex::new(String::new()));
        let app = Router::new()
            .route(
                "/api/knowledge-assets/{identifier}",
                get(|| async {
                    (
                        StatusCode::NOT_FOUND,
                        Json(json!({"error": "No knowledge asset in context graph"})),
                    )
                }),
            )
            .route(
                "/api/query",
                post(
                    |State(seen): State<Arc<Mutex<String>>>, Json(body): Json<Value>| async move {
                        *seen.lock().unwrap() =
                            body["sparql"].as_str().unwrap_or_default().to_string();
                        Json(json!({
                            "result": {"bindings": [
                                {"s": {"type": "uri", "value": "urn:a"},
                                 "p": {"type": "uri", "value": "urn:p"},
                                 "o": {"type": "literal", "value": "one"}}
                            ]}
                        }))
                    },
                ),
            )
            .with_state(Arc::clone(&seen));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let config = RemoteConfig {
            base_url: url::Url::parse(&format!("http://{addr}")).unwrap(),
            proxy_token: None,
            dkg_token: None,
            timeout: Duration::from_secs(5),
        };
        let quads = fetch_ka_quads(
            &config,
            "cg",
            "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
            31337,
            12,
        )
        .await
        .unwrap();
        assert_eq!(quads.len(), 1);
        assert_eq!(quads[0].object, "\"one\"");
        let sparql = seen.lock().unwrap().clone();
        assert!(
            sparql.contains("_verifiable_memory/0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266/12"),
            "unexpected graph: {sparql}"
        );
        assert!(!sparql.contains("_shared_memory"));
        server.abort();
    }

    #[test]
    fn rejects_unsafe_iri_fragments() {
        assert!(validate_iri_fragment("cg:evidence", "cg").is_ok());
        assert!(validate_iri_fragment("cg:bad> .", "cg").is_err());
        assert!(validate_iri_fragment("ka\"name", "ka").is_err());
        assert!(validate_iri_fragment("ka name", "ka").is_err());
    }

    #[test]
    fn rejects_unsafe_key_ids() {
        assert!(validate_key_id("sha256:abc").is_err());
        assert!(validate_key_id("urn:evil> ?s ?p ?o").is_err());
        assert!(validate_key_id(&format!("sha256:{}", "aa".repeat(32))).is_ok());
    }
}
