use crate::bundle::EvidenceBundle;
use crate::error::{Result, SignerError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::Duration;
use url::Url;
use zeroize::Zeroizing;

pub const DEFAULT_PROXY_URL: &str = "http://127.0.0.1:8900";
const DKG_NS: &str = "http://dkg.io/ontology/";
const MAX_KA_NAME_LEN: usize = 256;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DkgQuad {
    pub subject: String,
    pub predicate: String,
    pub object: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompanionPlan {
    pub context_graph_id: String,
    pub ka_name: String,
    pub bundle_hash: String,
    pub subject: String,
    pub author_address: String,
    pub quads: Vec<DkgQuad>,
}

impl CompanionPlan {
    pub fn new(
        bundle: &EvidenceBundle,
        context_graph_id: &str,
        ka_name: Option<String>,
    ) -> Result<Self> {
        let context_graph_id = context_graph_id.trim();
        if context_graph_id.is_empty() || context_graph_id.len() > 512 {
            return Err(SignerError::Dkg(
                "contextGraphId must be 1..=512 characters".to_string(),
            ));
        }
        let bundle_hash = bundle.bundle_hash()?;
        let hash_hex = bundle_hash
            .strip_prefix("sha256:")
            .unwrap_or(&bundle_hash)
            .to_string();
        let ka_name = ka_name.unwrap_or_else(|| format!("pqc-evidence-{}", &hash_hex[..12]));
        validate_ka_name(&ka_name)?;
        let subject = format!("urn:dkg:pqc:evidence:{hash_hex}");
        let bundle_json = serde_json::to_string(bundle)?;

        let mut quads = vec![
            quad(&subject, "pqcEvidenceBundle", rdf_literal(&bundle_json)),
            quad(&subject, "pqcBundleHash", rdf_literal(&bundle_hash)),
            quad(
                &subject,
                "pqcAuthor",
                rdf_literal(&bundle.data.author_address),
            ),
            quad(&subject, "pqcProofKeyId", rdf_literal(&bundle.proof.key_id)),
            quad(
                &subject,
                "pqcProofProfile",
                rdf_literal(&bundle.proof.profile),
            ),
        ];
        if let Some(ual) = &bundle.data.ual {
            quads.push(quad(&subject, "pqcDataUal", rdf_literal(ual)));
        }

        Ok(Self {
            context_graph_id: context_graph_id.to_string(),
            ka_name,
            bundle_hash,
            subject,
            author_address: bundle.data.author_address.clone(),
            quads,
        })
    }

    pub fn urls(&self, base_url: &str) -> CompanionUrls {
        let base = base_url.trim_end_matches('/');
        let name = &self.ka_name;
        CompanionUrls {
            create: format!("{base}/api/knowledge-assets"),
            write: format!("{base}/api/knowledge-assets/{name}/wm/write"),
            finalize: format!("{base}/api/knowledge-assets/{name}/wm/finalize"),
            share: format!("{base}/api/knowledge-assets/{name}/swm/share"),
            publish: format!("{base}/api/knowledge-assets/{name}/vm/publish"),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CompanionUrls {
    pub create: String,
    pub write: String,
    pub finalize: String,
    pub share: String,
    pub publish: String,
}

#[derive(Clone)]
pub struct PublishConfig {
    pub base_url: Url,
    pub proxy_token: Option<Zeroizing<String>>,
    pub timeout: Duration,
    pub stage_only: bool,
}

impl std::fmt::Debug for PublishConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublishConfig")
            .field("base_url", &self.base_url.as_str())
            .field(
                "proxy_token",
                &self.proxy_token.as_ref().map(|_| "<redacted>"),
            )
            .field("timeout", &self.timeout)
            .field("stage_only", &self.stage_only)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishReport {
    pub ka_name: String,
    pub bundle_hash: String,
    pub subject: String,
    pub stage_only: bool,
    pub create: Value,
    pub write: Value,
    pub finalize: Value,
    pub share: Value,
    pub publish: Value,
}

pub async fn publish_bundle(plan: &CompanionPlan, config: &PublishConfig) -> Result<PublishReport> {
    if config.base_url.scheme() != "http" {
        return Err(SignerError::Dkg(
            "companion publish expects the local HTTP proxy URL, not a direct HTTPS DKG URL"
                .to_string(),
        ));
    }
    let urls = plan.urls(config.base_url.as_str());
    let client = reqwest::Client::builder()
        .timeout(config.timeout)
        .build()
        .map_err(|error| SignerError::Dkg(format!("HTTP client: {error}")))?;
    let token = config.proxy_token.as_deref().map(|value| value.as_str());

    let create = post_json(
        &client,
        &urls.create,
        token,
        &json!({
            "contextGraphId": plan.context_graph_id,
            "name": plan.ka_name,
            "finalize": false,
        }),
    )
    .await?;

    let write = post_json(
        &client,
        &urls.write,
        token,
        &json!({
            "contextGraphId": plan.context_graph_id,
            "quads": plan.quads,
        }),
    )
    .await?;

    let finalize = post_json(
        &client,
        &urls.finalize,
        token,
        &json!({
            "contextGraphId": plan.context_graph_id,
            "authorAgentAddress": plan.author_address,
        }),
    )
    .await?;

    let share = post_json(
        &client,
        &urls.share,
        token,
        &json!({
            "contextGraphId": plan.context_graph_id,
            "entities": "all",
        }),
    )
    .await?;

    let publish = if config.stage_only {
        Value::Null
    } else {
        post_json(
            &client,
            &urls.publish,
            token,
            &json!({ "contextGraphId": plan.context_graph_id }),
        )
        .await?
    };

    Ok(PublishReport {
        ka_name: plan.ka_name.clone(),
        bundle_hash: plan.bundle_hash.clone(),
        subject: plan.subject.clone(),
        stage_only: config.stage_only,
        create,
        write,
        finalize,
        share,
        publish,
    })
}

async fn post_json(
    client: &reqwest::Client,
    url: &str,
    proxy_token: Option<&str>,
    body: &Value,
) -> Result<Value> {
    let mut request = client.post(url).json(body);
    if let Some(token) = proxy_token {
        request = request.header("x-pqc-proxy-token", token);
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
    if text.trim().is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_str(&text).or(Ok(Value::String(text)))
}

fn quad(subject: &str, predicate: &str, object: String) -> DkgQuad {
    DkgQuad {
        subject: subject.to_string(),
        predicate: format!("{DKG_NS}{predicate}"),
        object,
    }
}

fn rdf_literal(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for character in value.chars() {
        match character {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn validate_ka_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > MAX_KA_NAME_LEN
        || name.chars().any(|character| {
            character.is_whitespace()
                || matches!(
                    character,
                    '/' | '<' | '>' | '"' | '{' | '}' | '|' | '^' | '`' | '\\'
                )
        })
    {
        return Err(SignerError::Dkg(format!(
            "invalid Knowledge Asset name {name:?}; use an IRI-safe name without slashes or whitespace"
        )));
    }
    Ok(())
}
