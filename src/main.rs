use clap::{Parser, Subcommand, ValueEnum};
use pqc_dkg_signer::types::{encode_b64, normalize_address};
use pqc_dkg_signer::{
    key_id_for, publish_bundle, sign_seal, supported_profiles, verify_attestation, CompanionPlan,
    DkgSeal, EvidenceBundle, KeyFile, PqcKeyPair, PqcSealAttestation, Profile, PublishConfig,
    SignOptions, TrustSnapshot, TrustStore, TrustedKey, VerificationPolicy, DEFAULT_PROXY_URL,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;
use url::Url;
use zeroize::Zeroizing;

const MAX_JSON_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Parser)]
#[command(
    name = "pqc-dkg-signer",
    version,
    about = "DKG-native post-quantum seal attestations"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate an encrypted PQC key file.
    Keygen {
        #[arg(long, value_enum, default_value = "ml-dsa-65")]
        profile: ProfileArg,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, env = "DKG_PQC_PASSPHRASE", hide_env_values = true)]
        passphrase: Option<String>,
        #[arg(long)]
        force: bool,
    },
    /// Print the key ID from the public key header (no passphrase needed).
    KeyId {
        #[arg(long)]
        key: PathBuf,
    },
    /// Sign a DKG finalize response into a detached PQC seal attestation.
    Sign {
        #[arg(long)]
        seal: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        created: Option<String>,
        #[arg(long)]
        expires: Option<String>,
        #[arg(long)]
        nonce: Option<String>,
        #[arg(long)]
        domain: Option<String>,
        #[arg(long, env = "DKG_PQC_PASSPHRASE", hide_env_values = true)]
        passphrase: Option<String>,
    },
    /// Verify a detached PQC seal attestation against the expected DKG seal.
    Verify {
        #[arg(long)]
        proof: PathBuf,
        #[arg(long)]
        seal: PathBuf,
        #[arg(long)]
        trust: Option<PathBuf>,
        #[arg(long)]
        author: Option<String>,
        #[arg(long)]
        allow_unbound: bool,
        #[arg(long)]
        no_expiry_check: bool,
        #[arg(long)]
        json: bool,
    },
    /// Print the deterministic bytes covered by the PQC signature.
    Canonical {
        #[arg(long)]
        proof: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// List profiles compiled into this binary.
    Profiles,
    /// Add or replace a key binding in a trust store.
    TrustAdd {
        #[arg(long)]
        trust: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        author: String,
        #[arg(long)]
        valid_from: Option<String>,
        #[arg(long)]
        valid_until: Option<String>,
        #[arg(long)]
        label: Option<String>,
    },
    /// Revoke a key binding in a trust store.
    TrustRevoke {
        #[arg(long)]
        trust: PathBuf,
        #[arg(long)]
        author: String,
        #[arg(long)]
        key_id: String,
    },
    /// Print a trust store.
    TrustList {
        #[arg(long)]
        trust: PathBuf,
    },
    /// Create a companion evidence bundle from a seal and proof.
    BundleCreate {
        #[arg(long)]
        seal: PathBuf,
        #[arg(long)]
        proof: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        ual: Option<String>,
        #[arg(long)]
        notes: Option<String>,
        #[arg(long)]
        trust: Option<PathBuf>,
        #[arg(long)]
        allow_unbound: bool,
    },
    /// Verify a companion evidence bundle.
    BundleVerify {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        trust: Option<PathBuf>,
        #[arg(long)]
        author: Option<String>,
        #[arg(long)]
        allow_unbound: bool,
        #[arg(long)]
        json: bool,
    },
    /// Publish a companion evidence bundle through the local PQC TLS proxy.
    BundlePublish {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        trust: PathBuf,
        #[arg(long)]
        context_graph: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value = DEFAULT_PROXY_URL)]
        proxy: String,
        #[arg(long, default_value_t = 30)]
        timeout_secs: u64,
        #[arg(long)]
        dry_run: bool,
        /// Stop after share; do not call vm/publish.
        #[arg(long)]
        stage_only: bool,
        /// Use vm/publish-async and poll the DKG publisher job.
        #[arg(long)]
        publish_async: bool,
        #[arg(long, default_value_t = 2)]
        poll_interval_secs: u64,
        #[arg(long, default_value_t = 300)]
        wait_timeout_secs: u64,
        #[arg(long, env = "DKG_PQC_PROXY_CLIENT_TOKEN", hide_env_values = true)]
        proxy_token: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ProfileArg {
    #[value(name = "ml-dsa-65")]
    MlDsa65,
    #[value(name = "slh-dsa-128s")]
    SlhDsa128s,
}

impl From<ProfileArg> for Profile {
    fn from(value: ProfileArg) -> Self {
        match value {
            ProfileArg::MlDsa65 => Profile::MlDsa65,
            ProfileArg::SlhDsa128s => Profile::SlhDsa128s,
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(1)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, Box<dyn std::error::Error>> {
    match cli.command {
        Command::Keygen {
            profile,
            out,
            passphrase,
            force,
        } => {
            if out.exists() && !force {
                return Err(format!(
                    "{} already exists; pass --force to overwrite",
                    out.display()
                )
                .into());
            }
            let passphrase = required_passphrase(passphrase)?;
            let profile: Profile = profile.into();
            let keypair = PqcKeyPair::generate(profile)?;
            KeyFile::save(&out, &keypair, &passphrase)?;
            println!("profile: {}", profile.as_str());
            println!("keyId: {}", keypair.key_id());
            println!("keyFile: {}", out.display());
            Ok(ExitCode::SUCCESS)
        }
        Command::KeyId { key } => {
            let (profile, public_key) = KeyFile::read_public(&key)?;
            println!("profile: {}", profile.as_str());
            println!("keyId: {}", key_id_for(profile, &public_key));
            Ok(ExitCode::SUCCESS)
        }
        Command::Sign {
            seal,
            key,
            out,
            created,
            expires,
            nonce,
            domain,
            passphrase,
        } => {
            let passphrase = required_passphrase(passphrase)?;
            let seal: DkgSeal = read_json(&seal)?;
            let keypair = KeyFile::load(&key, &passphrase)?;
            let options = SignOptions {
                created,
                expires,
                nonce,
                domain,
            };
            let attestation = sign_seal(&seal, &keypair, &options)?;
            let json = attestation.to_json_pretty()?;
            match out {
                Some(path) => {
                    fs::write(&path, json.as_bytes())?;
                    println!("proof: {}", path.display());
                    println!("keyId: {}", attestation.key_id);
                }
                None => println!("{json}"),
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Verify {
            proof,
            seal,
            trust,
            author,
            allow_unbound,
            no_expiry_check,
            json,
        } => {
            let attestation: PqcSealAttestation = read_json(&proof)?;
            let seal: DkgSeal = read_json(&seal)?;
            let trust_store = match trust {
                Some(path) => Some(read_trust_store(&path)?),
                None => None,
            };
            let policy = VerificationPolicy {
                expected_author: author,
                allowed_profiles: supported_profiles(),
                require_key_binding: !allow_unbound,
                check_expiry: !no_expiry_check,
                ..VerificationPolicy::default()
            };
            let report = verify_attestation(&attestation, &seal, &policy, trust_store.as_ref());
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("valid: {}", report.is_valid);
                println!("integrityValid: {}", report.integrity_valid);
                println!("authorshipBound: {}", report.authorship_bound);
                println!("trusted: {}", report.trusted);
                println!("profile: {}", report.profile);
                println!("keyId: {}", report.key_id);
                for error in &report.errors {
                    println!("error: {error}");
                }
                if report.is_valid {
                    println!("result: PASS");
                } else {
                    println!("result: FAIL");
                }
            }
            if report.is_valid {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(2))
            }
        }
        Command::Canonical { proof, out } => {
            let attestation: PqcSealAttestation = read_json(&proof)?;
            attestation.validate_common()?;
            let bytes = attestation.canonical_signing_bytes()?;
            match out {
                Some(path) => {
                    fs::write(&path, &bytes)?;
                    println!("canonicalBytes: {}", path.display());
                }
                None => println!("{}", hex::encode(bytes)),
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::TrustAdd {
            trust,
            key,
            author,
            valid_from,
            valid_until,
            label,
        } => {
            let mut store = load_trust_or_default(&trust)?;
            let (profile, public_key) = KeyFile::read_public(&key)?;
            let author = normalize_address(&author, "author")?;
            let key_id = key_id_for(profile, &public_key);
            let trusted_key = TrustedKey {
                author_address: author.clone(),
                key_id: key_id.clone(),
                profile: profile.as_str().to_string(),
                public_key: encode_b64(&public_key),
                valid_from,
                valid_until,
                revoked: false,
                label,
            };
            store.upsert(trusted_key)?;
            fs::write(&trust, store.to_json_pretty()?)?;
            println!("trust: {}", trust.display());
            println!("author: {author}");
            println!("keyId: {key_id}");
            Ok(ExitCode::SUCCESS)
        }
        Command::TrustRevoke {
            trust,
            author,
            key_id,
        } => {
            let mut store = read_trust_store(&trust)?;
            store.revoke(&author, &key_id)?;
            fs::write(&trust, store.to_json_pretty()?)?;
            println!("revoked: {author} / {key_id}");
            Ok(ExitCode::SUCCESS)
        }
        Command::TrustList { trust } => {
            let store = read_trust_store(&trust)?;
            println!("{}", store.to_json_pretty()?);
            Ok(ExitCode::SUCCESS)
        }
        Command::BundleCreate {
            seal,
            proof,
            out,
            ual,
            notes,
            trust,
            allow_unbound,
        } => {
            let seal: DkgSeal = read_json(&seal)?;
            let proof: PqcSealAttestation = read_json(&proof)?;
            let trust_store = match trust {
                Some(path) => Some(read_trust_store(&path)?),
                None => None,
            };
            let policy = VerificationPolicy {
                require_key_binding: !allow_unbound,
                ..VerificationPolicy::default()
            };
            if !allow_unbound {
                let store = trust_store.as_ref().ok_or(
                    "bundle-create requires --trust unless --allow-unbound is explicitly set",
                )?;
                let report = verify_attestation(&proof, &seal, &policy, Some(store));
                if !report.is_valid {
                    return Err(format!(
                        "refusing to bundle an invalid proof: {:?}",
                        report.errors
                    )
                    .into());
                }
            }
            let snapshot = match &trust_store {
                Some(store) => {
                    let key = store
                        .find(&proof.author_address, &proof.key_id)
                        .ok_or("proof key is not present in the trust store")?;
                    Some(TrustSnapshot::from_trusted_key(
                        key,
                        Some(store.canonical_hash()?),
                    )?)
                }
                None => None,
            };
            let bundle = EvidenceBundle::new(seal, proof, ual, snapshot, notes)?;
            fs::write(&out, bundle.to_json_pretty()?)?;
            println!("bundle: {}", out.display());
            Ok(ExitCode::SUCCESS)
        }
        Command::BundleVerify {
            bundle,
            trust,
            author,
            allow_unbound,
            json,
        } => {
            let bundle: EvidenceBundle = read_json(&bundle)?;
            let trust_store = match trust {
                Some(path) => Some(read_trust_store(&path)?),
                None => None,
            };
            let policy = VerificationPolicy {
                expected_author: author,
                require_key_binding: !allow_unbound,
                ..VerificationPolicy::default()
            };
            let report = bundle.verify(&policy, trust_store.as_ref());
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("valid: {}", report.is_valid);
                println!("proofValid: {}", report.proof.is_valid);
                println!("integrityValid: {}", report.proof.integrity_valid);
                println!("authorshipBound: {}", report.proof.authorship_bound);
                for error in &report.errors {
                    println!("error: {error}");
                }
                println!("result: {}", if report.is_valid { "PASS" } else { "FAIL" });
            }
            if report.is_valid {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(2))
            }
        }
        Command::BundlePublish {
            bundle,
            trust,
            context_graph,
            name,
            proxy,
            timeout_secs,
            dry_run,
            stage_only,
            publish_async,
            poll_interval_secs,
            wait_timeout_secs,
            proxy_token,
        } => {
            let bundle: EvidenceBundle = read_json(&bundle)?;
            let trust_store = read_trust_store(&trust)?;
            let verification = bundle.verify(&VerificationPolicy::default(), Some(&trust_store));
            if !verification.is_valid {
                return Err(format!(
                    "refusing to publish an invalid bundle: {:?}",
                    verification.errors
                )
                .into());
            }
            let plan = CompanionPlan::new(&bundle, &context_graph, name)?;
            let proxy_url =
                Url::parse(&proxy).map_err(|error| format!("invalid proxy URL: {error}"))?;
            if proxy_url.scheme() != "http" {
                return Err("bundle-publish currently requires the local http:// proxy URL".into());
            }
            if !(1..=600).contains(&timeout_secs) {
                return Err("timeout_secs must be between 1 and 600".into());
            }
            if !(1..=3600).contains(&poll_interval_secs) {
                return Err("poll_interval_secs must be between 1 and 3600".into());
            }
            if !(1..=86400).contains(&wait_timeout_secs) {
                return Err("wait_timeout_secs must be between 1 and 86400".into());
            }
            let proxy_token = match proxy_token {
                Some(value) if !value.is_empty() => {
                    if value.contains('\r') || value.contains('\n') {
                        return Err("proxy token must not contain CR/LF".into());
                    }
                    Some(Zeroizing::new(value))
                }
                _ => None,
            };
            if dry_run {
                let urls = plan.urls(proxy_url.as_str());
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "proxy": proxy_url.as_str(),
                        "plan": plan,
                        "urls": urls,
                    }))?
                );
                return Ok(ExitCode::SUCCESS);
            }
            let config = PublishConfig {
                base_url: proxy_url,
                proxy_token,
                timeout: Duration::from_secs(timeout_secs),
                stage_only,
                publish_async,
                poll_interval: Duration::from_secs(poll_interval_secs),
                wait_timeout: Duration::from_secs(wait_timeout_secs),
            };
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|error| format!("tokio runtime: {error}"))?;
            let published = runtime.block_on(publish_bundle(&plan, &config))?;
            println!("{}", serde_json::to_string_pretty(&published)?);
            Ok(ExitCode::SUCCESS)
        }
        Command::Profiles => {
            for profile in supported_profiles() {
                println!("{}", profile.as_str());
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn required_passphrase(value: Option<String>) -> Result<String, Box<dyn std::error::Error>> {
    match value {
        Some(value) if !value.is_empty() => Ok(value),
        _ => Err("passphrase is required; set DKG_PQC_PASSPHRASE".into()),
    }
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, Box<dyn std::error::Error>> {
    let metadata = fs::metadata(path)?;
    if metadata.len() > MAX_JSON_BYTES {
        return Err(format!(
            "{} is larger than the {} byte JSON limit",
            path.display(),
            MAX_JSON_BYTES
        )
        .into());
    }
    let bytes = fs::read(path)?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn read_trust_store(path: &Path) -> Result<TrustStore, Box<dyn std::error::Error>> {
    let metadata = fs::metadata(path)?;
    if metadata.len() > MAX_JSON_BYTES {
        return Err(format!(
            "{} is larger than the {} byte JSON limit",
            path.display(),
            MAX_JSON_BYTES
        )
        .into());
    }
    let text = fs::read_to_string(path)?;
    Ok(TrustStore::from_json_str(&text)?)
}

fn load_trust_or_default(path: &Path) -> Result<TrustStore, Box<dyn std::error::Error>> {
    if path.is_file() {
        read_trust_store(path)
    } else {
        Ok(TrustStore::default())
    }
}
