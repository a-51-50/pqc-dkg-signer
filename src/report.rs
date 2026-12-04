//! Self-contained printable evidence report.
//!
//! The authoritative artifacts stay the DKG seal, the detached PQC proof and
//! the wallet-signed key binding. This module only renders them for humans; it
//! never adds trust of its own. All dynamic values are HTML-escaped, including
//! the embedded raw JSON.

use crate::bundle::{BundleReport, EvidenceBundle};
use crate::error::Result;
use crate::types::TrustStore;

pub fn render_evidence_report(
    bundle: &EvidenceBundle,
    report: &BundleReport,
    trust: Option<&TrustStore>,
) -> Result<String> {
    let bundle_hash = bundle.bundle_hash()?;
    let trust_hash = trust
        .map(TrustStore::canonical_hash)
        .transpose()?
        .unwrap_or_else(|| "not supplied".to_string());
    let binding = bundle.key_binding.as_ref();
    let binding_hash = binding
        .map(|binding| binding.binding_hash())
        .transpose()?
        .unwrap_or_else(|| "not embedded".to_string());
    let status = if report.is_valid { "PASS" } else { "FAIL" };
    let status_class = if report.is_valid { "pass" } else { "fail" };

    let mut rows = String::new();
    rows.push_str(&row("Data UAL", bundle.data.ual.as_deref()));
    rows.push_str(&row("Context graph", Some(&bundle.data.context_graph_id)));
    rows.push_str(&row("Knowledge Asset", bundle.data.ka_name.as_deref()));
    rows.push_str(&row("Author", Some(&bundle.data.author_address)));
    rows.push_str(&row("Merkle root", Some(&bundle.data.merkle_root)));
    rows.push_str(&row("EIP-712 digest", Some(&bundle.proof.eip712_digest)));
    rows.push_str(&row("reservedKaId", Some(&bundle.proof.reserved_ka_id)));
    rows.push_str(&row("Chain id", Some(&bundle.proof.chain_id.to_string())));
    rows.push_str(&row("KAv10 address", Some(&bundle.proof.kav10_address)));
    rows.push_str(&row("PQC profile", Some(&bundle.proof.profile)));
    rows.push_str(&row("PQC key ID", Some(&bundle.proof.key_id)));
    rows.push_str(&row("Proof created", Some(&bundle.proof.created)));
    rows.push_str(&row("Proof expires", bundle.proof.expires.as_deref()));
    rows.push_str(&row("Bundle hash", Some(&bundle_hash)));
    rows.push_str(&row("Key binding hash", Some(&binding_hash)));
    rows.push_str(&row("Trust store hash", Some(&trust_hash)));

    let binding_section = match binding {
        Some(binding) => format!(
            "<section><h2>Wallet key binding</h2><table>{}{}{}{}{}{}{}</table></section>",
            row("Author", Some(&binding.author_address)),
            row("Key ID", Some(&binding.key_id)),
            row("Profile", Some(&binding.profile)),
            row("Valid from", binding.valid_from.as_deref()),
            row("Valid until", binding.valid_until.as_deref()),
            row("EIP-712 digest", Some(&binding.eip712_digest)),
            row("Revocation URI", binding.revocation_uri.as_deref()),
        ),
        None => String::new(),
    };

    let mut checks = String::new();
    checks.push_str(&check("PQC proof valid", report.proof.is_valid));
    checks.push_str(&check("PQC integrity valid", report.proof.integrity_valid));
    checks.push_str(&check("Authorship bound", report.proof.authorship_bound));
    checks.push_str(&check("Trusted key", report.proof.trusted));
    checks.push_str(&check("Key binding embedded", binding.is_some()));
    checks.push_str(&check("Overall verdict", report.is_valid));

    let errors = if report.errors.is_empty() {
        "<p class=\"ok\">No verification errors.</p>".to_string()
    } else {
        let items = report
            .errors
            .iter()
            .map(|error| format!("<li>{}</li>", escape(error)))
            .collect::<String>();
        format!("<section><h2>Errors</h2><ul class=\"errors\">{items}</ul></section>")
    };

    let raw_json = escape(&serde_json::to_string_pretty(bundle)?);
    let notes = bundle
        .notes
        .as_deref()
        .map(|notes| format!("<p class=\"notes\">{}</p>", escape(notes)))
        .unwrap_or_default();

    Ok(format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PQC evidence report — {status}</title>
<style>
:root {{ color-scheme: light; }}
body {{ font: 15px/1.5 system-ui, -apple-system, Segoe UI, sans-serif; margin: 2rem auto; max-width: 60rem; color: #1b1f24; }}
h1 {{ margin: 0 0 .25rem; font-size: 1.6rem; }}
h2 {{ margin: 1.5rem 0 .5rem; font-size: 1.1rem; }}
.badge {{ display: inline-block; padding: .2rem .6rem; border-radius: 999px; font-weight: 700; color: #fff; }}
.pass {{ background: #1f7a3d; }}
.fail {{ background: #a32626; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{ text-align: left; vertical-align: top; padding: .35rem .5rem; border-bottom: 1px solid #d7dce1; }}
th {{ width: 15rem; color: #4a5560; font-weight: 600; }}
td {{ overflow-wrap: anywhere; font-family: ui-monospace, Consolas, monospace; font-size: .86rem; }}
ul {{ margin: .3rem 0; padding-left: 1.2rem; }}
.ok {{ color: #1f7a3d; }}
.errors {{ color: #a32626; }}
.notes {{ white-space: pre-wrap; }}
details {{ margin-top: 1.5rem; }}
pre {{ white-space: pre-wrap; overflow-wrap: anywhere; background: #f5f7f9; padding: .75rem; border-radius: 6px; font-size: .78rem; }}
@media print {{ body {{ margin: 0; max-width: none; }} details {{ display: none; }} }}
</style>
</head>
<body>
<p><span class="badge {status_class}">{status}</span></p>
<h1>PQC evidence report</h1>
<p>Detached ML-DSA/SLH-DSA co-signature over a DKG V10 Knowledge Asset, with a wallet-signed PQC key binding.</p>
{notes}
<section><h2>Knowledge Asset</h2><table>{rows}</table></section>
{binding_section}
<section><h2>Verification</h2><table>{checks}</table></section>
{errors}
<details><summary>Raw evidence bundle (JSON)</summary><pre>{raw_json}</pre></details>
<p class="notes">Generated by pqc-dkg-signer. The DKG seal, PQC proof and wallet binding are authoritative; this page is a presentation artifact.</p>
</body>
</html>
"#
    ))
}

fn row(label: &str, value: Option<&str>) -> String {
    format!(
        "<tr><th>{}</th><td>{}</td></tr>",
        escape(label),
        escape(value.filter(|value| !value.is_empty()).unwrap_or("—"))
    )
}

fn check(label: &str, passed: bool) -> String {
    format!(
        "<tr><th>{}</th><td>{}</td></tr>",
        escape(label),
        if passed { "PASS" } else { "FAIL" }
    )
}

fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_html_metacharacters() {
        assert_eq!(
            escape(r#"<script>alert("x")&'</script>"#),
            "&lt;script&gt;alert(&quot;x&quot;)&amp;&#39;&lt;/script&gt;"
        );
    }
}
