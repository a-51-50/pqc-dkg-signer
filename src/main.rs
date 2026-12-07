use clap::{Parser, Subcommand, ValueEnum};
use pqc_dkg_signer::types::{encode_b64, hex32_bytes, normalize_address};
use pqc_dkg_signer::{
    fetch_author_signature, fetch_ka_quads, fetch_key_binding, fetch_key_revocation,
    ka_number_from_reserved, key_id_for, now_rfc3339, parse_rfc3339, publish_plan,
    render_evidence_report, sign_seal, supported_profiles, verify_attestation,
    verify_created_event, verify_evidence_pack, verify_onchain, verify_timestamp_reply,
    verify_timestamp_with_openssl, write_evidence_pack, CompanionPlan, DkgAuthorAttestation,
    DkgQuadTerms, DkgSeal, EvidenceBundle, KeyFile, OnchainConfig, PackTimestampRef, PqcKeyBinding,
    PqcKeyPair, PqcKeyRevocation, PqcSealAttestation, Profile, PublishConfig, RemoteConfig,
    SignOptions, TimestampClient, TimestampMetadata, TrustSnapshot, TrustStore, TrustedKey,
    VerificationPolicy, DEFAULT_PROXY_URL,
};
use sha2::Digest as _;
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
    /// Re-encrypt a key file under a new passphrase without changing its key ID.
    KeyRekey {
        #[arg(long)]
        key: PathBuf,
        /// Destination for the re-encrypted key; must differ from --key.
        #[arg(long)]
        out: PathBuf,
        #[arg(long, env = "DKG_PQC_PASSPHRASE", hide_env_values = true)]
        passphrase: Option<String>,
        #[arg(long, env = "DKG_PQC_NEW_PASSPHRASE", hide_env_values = true)]
        new_passphrase: Option<String>,
        #[arg(long)]
        force: bool,
    },
    /// Protect a passphrase key with Windows DPAPI (current user).
    KeyProtect {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, env = "DKG_PQC_PASSPHRASE", hide_env_values = true)]
        passphrase: Option<String>,
        #[arg(long)]
        force: bool,
    },
    /// Export a DPAPI-protected key back to a passphrase-encrypted file.
    KeyUnprotect {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, env = "DKG_PQC_NEW_PASSPHRASE", hide_env_values = true)]
        new_passphrase: Option<String>,
        #[arg(long)]
        force: bool,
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
    /// Create an unsigned wallet key-binding template and EIP-712 typed data.
    KeyBindingCreate {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        author: String,
        #[arg(long)]
        chain_id: u64,
        #[arg(long)]
        valid_from: Option<String>,
        #[arg(long)]
        valid_until: Option<String>,
        #[arg(long)]
        revocation_uri: Option<String>,
        #[arg(long)]
        created: Option<String>,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        typed_data: Option<PathBuf>,
    },
    /// Attach a wallet signature to a key-binding template and verify it.
    KeyBindingSign {
        #[arg(long)]
        binding: PathBuf,
        #[arg(long)]
        signature: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify a wallet-signed key binding and its validity window.
    KeyBindingVerify {
        #[arg(long)]
        binding: PathBuf,
        #[arg(long)]
        author: Option<String>,
        #[arg(long)]
        at: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Fetch and verify a key binding from DKG shared memory.
    KeyBindingFetch {
        #[arg(long)]
        key_id: String,
        #[arg(long)]
        context_graph: String,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long, default_value = DEFAULT_PROXY_URL)]
        proxy: String,
        #[arg(long, default_value_t = 30)]
        timeout_secs: u64,
        #[arg(long, env = "DKG_PQC_PROXY_CLIENT_TOKEN", hide_env_values = true)]
        proxy_token: Option<String>,
    },
    /// Import a wallet-signed key binding into a trust store.
    KeyBindingTrust {
        #[arg(long)]
        binding: PathBuf,
        #[arg(long)]
        trust: PathBuf,
        #[arg(long)]
        label: Option<String>,
    },
    /// Print the companion DKG quads for a wallet-signed key binding.
    KeyBindingQuads {
        #[arg(long)]
        binding: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Create an unsigned wallet revocation template and EIP-712 typed data.
    KeyBindingRevokeCreate {
        #[arg(long)]
        author: String,
        #[arg(long)]
        key_id: String,
        #[arg(long)]
        chain_id: u64,
        #[arg(long)]
        revoked_at: Option<String>,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        typed_data: Option<PathBuf>,
    },
    /// Attach a wallet signature to a revocation template and verify it.
    KeyBindingRevokeSign {
        #[arg(long)]
        revocation: PathBuf,
        #[arg(long)]
        signature: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify a wallet-signed revocation.
    KeyBindingRevokeVerify {
        #[arg(long)]
        revocation: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Fetch and verify a revocation from DKG shared memory.
    KeyBindingRevokeFetch {
        #[arg(long)]
        key_id: String,
        #[arg(long)]
        context_graph: String,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long, default_value = DEFAULT_PROXY_URL)]
        proxy: String,
        #[arg(long, default_value_t = 30)]
        timeout_secs: u64,
        #[arg(long, env = "DKG_PQC_PROXY_CLIENT_TOKEN", hide_env_values = true)]
        proxy_token: Option<String>,
    },
    /// Apply a wallet-signed revocation to a trust store.
    KeyBindingRevokeTrust {
        #[arg(long)]
        revocation: PathBuf,
        #[arg(long)]
        trust: PathBuf,
    },
    /// Create unsigned new-binding and old-revocation artifacts for a rotation.
    KeyBindingRotatePlan {
        #[arg(long)]
        old_binding: PathBuf,
        #[arg(long)]
        new_key: PathBuf,
        #[arg(long)]
        valid_from: Option<String>,
        #[arg(long)]
        valid_until: Option<String>,
        #[arg(long)]
        revoked_at: Option<String>,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        out_dir: PathBuf,
    },
    /// Apply a signed rotation to a trust store after both wallet signatures.
    KeyBindingRotateApply {
        #[arg(long)]
        old_revocation: PathBuf,
        #[arg(long)]
        new_binding: PathBuf,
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
        key_binding: Option<PathBuf>,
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
    /// Render a printable HTML evidence report for a bundle.
    BundleReport {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        trust: Option<PathBuf>,
        #[arg(long)]
        author: Option<String>,
        #[arg(long)]
        allow_unbound: bool,
        #[arg(long)]
        out: PathBuf,
    },
    /// Write a portable evidence pack with artifacts and a SHA-256 manifest.
    BundlePack {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        trust: Option<PathBuf>,
        #[arg(long)]
        author: Option<String>,
        #[arg(long)]
        allow_unbound: bool,
        /// Raw RFC 3161 TimeStampResp to include and verify against bundle.json.
        #[arg(long)]
        tsr: Option<PathBuf>,
        /// Timestamp metadata; defaults to `<tsr>.json`.
        #[arg(long)]
        timestamp_meta: Option<PathBuf>,
        /// PQC key used to sign manifest.json.
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(long, env = "DKG_PQC_PASSPHRASE", hide_env_values = true)]
        passphrase: Option<String>,
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Request an RFC 3161 timestamp token for a bundle file.
    BundleTimestamp {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        tsa_url: String,
        /// Raw DER TimeStampResp (`.tsr`) output path.
        #[arg(long)]
        out: PathBuf,
        /// JSON metadata output path; defaults to `<out>.json`.
        #[arg(long)]
        meta: Option<PathBuf>,
        #[arg(long, default_value_t = 30)]
        timeout_secs: u64,
        #[arg(long)]
        force: bool,
    },
    /// Verify a stored RFC 3161 reply against a bundle and its metadata.
    BundleTimestampVerify {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        tsr: PathBuf,
        #[arg(long)]
        meta: PathBuf,
        /// PEM CA bundle for full OpenSSL CMS/TSA chain verification.
        #[arg(long)]
        tsa_ca: Option<PathBuf>,
        /// OpenSSL binary used when --tsa-ca is set.
        #[arg(long, default_value = "openssl")]
        openssl_bin: String,
        #[arg(long)]
        json: bool,
    },
    /// Verify every file and artifact in a portable evidence pack.
    BundlePackVerify {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        trust: Option<PathBuf>,
        #[arg(long)]
        author: Option<String>,
        #[arg(long)]
        allow_unbound: bool,
        /// Fail if manifest.sig.json is missing.
        #[arg(long)]
        require_manifest_signature: bool,
        #[arg(long)]
        json: bool,
    },
    /// Verify a bundle against its wallet binding fetched from DKG shared memory.
    BundleVerifyOnline {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        context_graph: String,
        #[arg(long, default_value = DEFAULT_PROXY_URL)]
        proxy: String,
        #[arg(long, default_value_t = 30)]
        timeout_secs: u64,
        #[arg(long, env = "DKG_PQC_PROXY_CLIENT_TOKEN", hide_env_values = true)]
        proxy_token: Option<String>,
        /// Direct DKG bearer token; bypasses the proxy for local/test access.
        #[arg(long, env = "DKG_BEARER_TOKEN", hide_env_values = true)]
        dkg_token: Option<String>,
        /// Also recompute the DKG V10 root and verify the author attestation.
        #[arg(long)]
        verify_seal: bool,
        /// Compact DKG author signature r; skips the `_meta` fetch.
        #[arg(long, requires = "verify_seal")]
        author_r: Option<String>,
        /// Compact DKG author signature vs; skips the `_meta` fetch.
        #[arg(long, requires = "verify_seal")]
        author_vs: Option<String>,
        /// Optional private subtree root (32-byte hex), repeatable.
        #[arg(long, requires = "verify_seal")]
        private_root: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Independently recompute a DKG V10 Merkle root and author attestation.
    DkgVerify {
        #[arg(long)]
        seal: PathBuf,
        /// JSON array of {subject,predicate,object}, or an object with `quads`.
        #[arg(long)]
        quads: PathBuf,
        /// Compact EIP-712 author signature r (32-byte hex).
        #[arg(long)]
        author_r: Option<String>,
        /// Compact EIP-712 author signature vs (32-byte EIP-2098 hex).
        #[arg(long)]
        author_vs: Option<String>,
        /// Optional private subtree root, repeatable (32-byte hex).
        #[arg(long)]
        private_root: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Fetch a published KA's SWM quads and `_meta` seal signature, then verify.
    DkgVerifyOnline {
        #[arg(long)]
        seal: PathBuf,
        #[arg(long)]
        context_graph: String,
        #[arg(long)]
        proxy: String,
        #[arg(long, default_value_t = 30)]
        timeout_secs: u64,
        #[arg(long, env = "DKG_PQC_PROXY_CLIENT_TOKEN", hide_env_values = true)]
        proxy_token: Option<String>,
        /// Direct DKG bearer token; bypasses the proxy for local/test access.
        #[arg(long, env = "DKG_BEARER_TOKEN", hide_env_values = true)]
        dkg_token: Option<String>,
        /// Skip the `_meta` fetch and verify these compact signature parts.
        #[arg(long)]
        author_r: Option<String>,
        #[arg(long)]
        author_vs: Option<String>,
        #[arg(long)]
        private_root: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Cross-check a seal against DKGKnowledgeAssets on an EVM JSON-RPC node.
    DkgVerifyOnchain {
        #[arg(long)]
        seal: PathBuf,
        #[arg(long)]
        rpc_url: String,
        /// DKGKnowledgeAssets ERC-721 / Merkle-root contract address.
        #[arg(long)]
        storage_contract: String,
        /// Expected NFT owner. Defaults to the seal author.
        #[arg(long)]
        expected_owner: Option<String>,
        /// Expected event author. Defaults to the seal author; owner may differ
        /// after an NFT transfer.
        #[arg(long)]
        expected_author: Option<String>,
        /// Replay KnowledgeAssetCreated logs for the packed kaId.
        #[arg(long)]
        check_created_event: bool,
        /// First block for the event scan (decimal or 0x hex).
        #[arg(long, default_value = "0x0")]
        event_from_block: String,
        #[arg(long, default_value_t = 30)]
        timeout_secs: u64,
        #[arg(long)]
        json: bool,
    },
    /// Print the DKG AuthorAttestation typed data and EIP-712 digest for a seal.
    DkgDigest {
        #[arg(long)]
        seal: PathBuf,
        #[arg(long)]
        typed_data: Option<PathBuf>,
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
        #[command(flatten)]
        publish: PublishOptions,
    },
    /// Publish a wallet-signed key binding as a companion DKG Knowledge Asset.
    KeyBindingPublish {
        #[arg(long)]
        binding: PathBuf,
        #[arg(long)]
        context_graph: String,
        #[arg(long)]
        name: Option<String>,
        /// Local DKG agent that authors the companion KA. Defaults to the
        /// binding author; the wallet signature remains authoritative.
        #[arg(long)]
        ka_author: Option<String>,
        #[command(flatten)]
        publish: PublishOptions,
    },
    /// Publish a wallet-signed key revocation as a companion DKG Knowledge Asset.
    KeyBindingRevokePublish {
        #[arg(long)]
        revocation: PathBuf,
        #[arg(long)]
        context_graph: String,
        #[arg(long)]
        name: Option<String>,
        /// Local DKG agent that authors the companion KA.
        #[arg(long)]
        ka_author: Option<String>,
        #[command(flatten)]
        publish: PublishOptions,
    },
}

#[derive(Debug, Clone, clap::Args)]
struct PublishOptions {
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
    // Clap builds the full subcommand tree before dispatch. With the complete
    // DKG key-binding command surface that exceeds the default 1 MiB Windows
    // main-thread stack in debug builds, so run the CLI on an explicit stack.
    match std::thread::Builder::new()
        .name("pqc-dkg-signer".to_string())
        .stack_size(8 * 1024 * 1024)
        .spawn(run_cli)
    {
        Ok(handle) => handle.join().unwrap_or_else(|_| ExitCode::from(1)),
        Err(error) => {
            eprintln!("error: could not start the CLI thread: {error}");
            ExitCode::from(1)
        }
    }
}

fn run_cli() -> ExitCode {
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
        Command::KeyRekey {
            key,
            out,
            passphrase,
            new_passphrase,
            force,
        } => {
            if key == out {
                return Err("--out must differ from --key; rekey to a new file".into());
            }
            if out.exists() && !force {
                return Err(format!(
                    "{} already exists; pass --force to overwrite",
                    out.display()
                )
                .into());
            }
            let old_passphrase = if KeyFile::requires_passphrase(&key)? {
                required_passphrase(passphrase)?
            } else {
                passphrase.unwrap_or_default()
            };
            let new_passphrase = match new_passphrase {
                Some(value) if !value.is_empty() => value,
                _ => return Err("new passphrase is required; set DKG_PQC_NEW_PASSPHRASE".into()),
            };
            let keypair = KeyFile::rekey(&key, &out, &old_passphrase, &new_passphrase)?;
            println!("profile: {}", keypair.profile().as_str());
            println!("keyId: {}", keypair.key_id());
            println!("keyFile: {}", out.display());
            println!(
                "oldKeyFile: {} (remove it after verifying the new file)",
                key.display()
            );
            Ok(ExitCode::SUCCESS)
        }
        Command::KeyProtect {
            key,
            out,
            passphrase,
            force,
        } => {
            if key == out {
                return Err("--out must differ from --key; protect to a new file".into());
            }
            if out.exists() && !force {
                return Err(format!(
                    "{} already exists; pass --force to overwrite",
                    out.display()
                )
                .into());
            }
            let passphrase = required_passphrase(passphrase)?;
            let keypair = KeyFile::protect_dpapi(&key, &out, &passphrase)?;
            println!("profile: {}", keypair.profile().as_str());
            println!("keyId: {}", keypair.key_id());
            println!("keyFile: {}", out.display());
            println!("protection: windows-dpapi");
            Ok(ExitCode::SUCCESS)
        }
        Command::KeyUnprotect {
            key,
            out,
            new_passphrase,
            force,
        } => {
            if key == out {
                return Err("--out must differ from --key; unprotect to a new file".into());
            }
            if out.exists() && !force {
                return Err(format!(
                    "{} already exists; pass --force to overwrite",
                    out.display()
                )
                .into());
            }
            let new_passphrase = match new_passphrase {
                Some(value) if !value.is_empty() => value,
                _ => return Err("new passphrase is required; set DKG_PQC_NEW_PASSPHRASE".into()),
            };
            let keypair = KeyFile::unprotect_dpapi(&key, &out, &new_passphrase)?;
            println!("profile: {}", keypair.profile().as_str());
            println!("keyId: {}", keypair.key_id());
            println!("keyFile: {}", out.display());
            println!("protection: passphrase");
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
            let seal: DkgSeal = read_json(&seal)?;
            let keypair = load_signing_key(&key, passphrase)?;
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
                binding_sha256: None,
                binding_eip712_digest: None,
                chain_id: None,
                revoked_at: None,
                revocation_sha256: None,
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
        Command::KeyBindingCreate {
            key,
            author,
            chain_id,
            valid_from,
            valid_until,
            revocation_uri,
            created,
            out,
            typed_data,
        } => {
            let (profile, public_key) = KeyFile::read_public(&key)?;
            let binding = PqcKeyBinding::new(
                &author,
                profile,
                &public_key,
                chain_id,
                valid_from,
                valid_until,
                revocation_uri,
                created,
            )?;
            fs::write(&out, binding.to_json_pretty()?)?;
            if let Some(path) = typed_data {
                fs::write(&path, serde_json::to_string_pretty(&binding.typed_data()?)?)?;
                println!("typedData: {}", path.display());
            }
            println!("binding: {}", out.display());
            println!("author: {}", binding.author_address);
            println!("keyId: {}", binding.key_id);
            println!("eip712Digest: {}", binding.eip712_digest);
            println!("signature: unsigned; sign the typed data in the author wallet");
            Ok(ExitCode::SUCCESS)
        }
        Command::KeyBindingSign {
            binding,
            signature,
            out,
        } => {
            let binding: PqcKeyBinding = read_json(&binding)?;
            let signed = binding.with_signature(&signature)?;
            fs::write(&out, signed.to_json_pretty()?)?;
            println!("binding: {}", out.display());
            println!("author: {}", signed.author_address);
            println!("keyId: {}", signed.key_id);
            println!("eip712Digest: {}", signed.eip712_digest);
            Ok(ExitCode::SUCCESS)
        }
        Command::KeyBindingVerify {
            binding,
            author,
            at,
            json,
        } => {
            let binding: PqcKeyBinding = read_json(&binding)?;
            let at_text = at.unwrap_or(now_rfc3339()?);
            let at_time = parse_rfc3339(&at_text, "at")?;
            let mut errors = Vec::new();
            if let Err(error) = binding.validate_signed() {
                errors.push(error.to_string());
            }
            let author_ok = author
                .as_deref()
                .map(|expected| binding.author_address.eq_ignore_ascii_case(expected))
                .unwrap_or(true);
            if !author_ok {
                errors.push("authorAddress does not match --author".to_string());
            }
            let active = binding.is_active_at(at_time, Duration::from_secs(300));
            if !active {
                errors.push(format!("binding is not active at {at_text}"));
            }
            let valid = errors.is_empty();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "valid": valid,
                        "signatureValid": binding.validate_signed().is_ok(),
                        "activeAt": at_text,
                        "authorAddress": binding.author_address,
                        "keyId": binding.key_id,
                        "profile": binding.profile,
                        "eip712Digest": binding.eip712_digest,
                        "bindingHash": binding.binding_hash()?,
                        "errors": errors,
                    }))?
                );
            } else {
                println!("valid: {valid}");
                println!("signatureValid: {}", binding.validate_signed().is_ok());
                println!("activeAt: {at_text}");
                println!("author: {}", binding.author_address);
                println!("keyId: {}", binding.key_id);
                for error in &errors {
                    println!("error: {error}");
                }
                println!("result: {}", if valid { "PASS" } else { "FAIL" });
            }
            if valid {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(2))
            }
        }
        Command::KeyBindingFetch {
            key_id,
            context_graph,
            out,
            proxy,
            timeout_secs,
            proxy_token,
        } => {
            let config = build_remote_config(&proxy, timeout_secs, proxy_token, None)?;
            let binding =
                new_runtime()?.block_on(fetch_key_binding(&config, &context_graph, &key_id))?;
            let json = binding.to_json_pretty()?;
            match out {
                Some(path) => {
                    fs::write(&path, json)?;
                    println!("binding: {}", path.display());
                    println!("author: {}", binding.author_address);
                    println!("keyId: {}", binding.key_id);
                    println!("bindingHash: {}", binding.binding_hash()?);
                }
                None => println!("{json}"),
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::KeyBindingTrust {
            binding,
            trust,
            label,
        } => {
            let binding: PqcKeyBinding = read_json(&binding)?;
            let trusted = binding.to_trusted_key(label)?;
            let mut store = load_trust_or_default(&trust)?;
            store.upsert(trusted)?;
            fs::write(&trust, store.to_json_pretty()?)?;
            println!("trust: {}", trust.display());
            println!("author: {}", binding.author_address);
            println!("keyId: {}", binding.key_id);
            println!("bindingHash: {}", binding.binding_hash()?);
            Ok(ExitCode::SUCCESS)
        }
        Command::KeyBindingQuads { binding, out } => {
            let binding: PqcKeyBinding = read_json(&binding)?;
            let quads = binding.quads()?;
            let json = serde_json::to_string_pretty(&quads)?;
            match out {
                Some(path) => {
                    fs::write(&path, json)?;
                    println!("quads: {}", path.display());
                }
                None => println!("{json}"),
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::KeyBindingRevokeCreate {
            author,
            key_id,
            chain_id,
            revoked_at,
            reason,
            out,
            typed_data,
        } => {
            let revoked_at = revoked_at.unwrap_or(now_rfc3339()?);
            let revocation = PqcKeyRevocation::new(&author, &key_id, revoked_at, reason, chain_id)?;
            fs::write(&out, serde_json::to_string_pretty(&revocation)?)?;
            if let Some(path) = typed_data {
                fs::write(
                    &path,
                    serde_json::to_string_pretty(&revocation.typed_data())?,
                )?;
                println!("typedData: {}", path.display());
            }
            println!("revocation: {}", out.display());
            println!("author: {}", revocation.author_address);
            println!("keyId: {}", revocation.key_id);
            println!("eip712Digest: {}", revocation.eip712_digest);
            println!("signature: unsigned; sign the typed data in the author wallet");
            Ok(ExitCode::SUCCESS)
        }
        Command::KeyBindingRevokeSign {
            revocation,
            signature,
            out,
        } => {
            let revocation: PqcKeyRevocation = read_json(&revocation)?;
            let signed = revocation.with_signature(&signature)?;
            fs::write(&out, serde_json::to_string_pretty(&signed)?)?;
            println!("revocation: {}", out.display());
            println!("author: {}", signed.author_address);
            println!("keyId: {}", signed.key_id);
            println!("revokedAt: {}", signed.revoked_at);
            Ok(ExitCode::SUCCESS)
        }
        Command::KeyBindingRevokeVerify { revocation, json } => {
            let revocation: PqcKeyRevocation = read_json(&revocation)?;
            let result = revocation.validate_signed();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "valid": result.is_ok(),
                        "authorAddress": revocation.author_address,
                        "keyId": revocation.key_id,
                        "revokedAt": revocation.revoked_at,
                        "eip712Digest": revocation.eip712_digest,
                        "revocationHash": revocation.revocation_hash()?,
                        "error": result.as_ref().err().map(|error| error.to_string()),
                    }))?
                );
            } else {
                println!("valid: {}", result.is_ok());
                println!("author: {}", revocation.author_address);
                println!("keyId: {}", revocation.key_id);
                println!("revokedAt: {}", revocation.revoked_at);
                if let Err(error) = &result {
                    println!("error: {error}");
                }
                println!("result: {}", if result.is_ok() { "PASS" } else { "FAIL" });
            }
            if result.is_ok() {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(2))
            }
        }
        Command::KeyBindingRevokeFetch {
            key_id,
            context_graph,
            out,
            proxy,
            timeout_secs,
            proxy_token,
        } => {
            let config = build_remote_config(&proxy, timeout_secs, proxy_token, None)?;
            let revocation = new_runtime()?
                .block_on(fetch_key_revocation(&config, &context_graph, &key_id))?
                .ok_or("no signed revocation is published for this key")?;
            let json = serde_json::to_string_pretty(&revocation)?;
            match out {
                Some(path) => {
                    fs::write(&path, json)?;
                    println!("revocation: {}", path.display());
                }
                None => println!("{json}"),
            }
            println!("author: {}", revocation.author_address);
            println!("keyId: {}", revocation.key_id);
            println!("revokedAt: {}", revocation.revoked_at);
            Ok(ExitCode::SUCCESS)
        }
        Command::KeyBindingRevokeTrust { revocation, trust } => {
            let revocation: PqcKeyRevocation = read_json(&revocation)?;
            let mut store = read_trust_store(&trust)?;
            revocation.apply_to_trust_store(&mut store)?;
            fs::write(&trust, store.to_json_pretty()?)?;
            println!("trust: {}", trust.display());
            println!(
                "revoked: {} / {}",
                revocation.author_address, revocation.key_id
            );
            println!("revokedAt: {}", revocation.revoked_at);
            Ok(ExitCode::SUCCESS)
        }
        Command::KeyBindingRotatePlan {
            old_binding,
            new_key,
            valid_from,
            valid_until,
            revoked_at,
            reason,
            out_dir,
        } => {
            let old: PqcKeyBinding = read_json(&old_binding)?;
            old.validate_signed()?;
            let (profile, public_key) = KeyFile::read_public(&new_key)?;
            let revoked_at = revoked_at.unwrap_or(now_rfc3339()?);
            let (new_binding, revocation) = PqcKeyBinding::rotation_plan(
                &old,
                profile,
                &public_key,
                valid_from,
                valid_until,
                revoked_at,
                reason,
            )?;
            fs::create_dir_all(&out_dir)?;
            let new_binding_path = out_dir.join("binding-new.json");
            let new_binding_typed = out_dir.join("binding-new-typed-data.json");
            let revocation_path = out_dir.join("revocation-old.json");
            let revocation_typed = out_dir.join("revocation-old-typed-data.json");
            fs::write(&new_binding_path, new_binding.to_json_pretty()?)?;
            fs::write(
                &new_binding_typed,
                serde_json::to_string_pretty(&new_binding.typed_data()?)?,
            )?;
            fs::write(&revocation_path, serde_json::to_string_pretty(&revocation)?)?;
            fs::write(
                &revocation_typed,
                serde_json::to_string_pretty(&revocation.typed_data())?,
            )?;
            fs::write(
                out_dir.join("rotation.json"),
                serde_json::to_string_pretty(&serde_json::json!({
                    "authorAddress": old.author_address,
                    "chainId": old.chain_id,
                    "oldKeyId": old.key_id,
                    "newKeyId": new_binding.key_id,
                    "oldBindingHash": old.binding_hash()?,
                    "newBindingHash": new_binding.binding_hash()?,
                    "oldRevocationHash": revocation.revocation_hash()?,
                    "revokedAt": revocation.revoked_at,
                }))?,
            )?;
            println!("outDir: {}", out_dir.display());
            println!("oldKeyId: {}", old.key_id);
            println!("newKeyId: {}", new_binding.key_id);
            println!("1. sign binding-new-typed-data.json in the author wallet");
            println!("2. sign revocation-old-typed-data.json in the author wallet");
            println!("3. key-binding-sign --binding binding-new.json --signature ...");
            println!("4. key-binding-revoke-sign --revocation revocation-old.json --signature ...");
            println!("5. key-binding-rotate-apply --old-revocation <signed> --new-binding <signed> --trust <store>");
            Ok(ExitCode::SUCCESS)
        }
        Command::KeyBindingRotateApply {
            old_revocation,
            new_binding,
            trust,
        } => {
            let revocation: PqcKeyRevocation = read_json(&old_revocation)?;
            let new_binding: PqcKeyBinding = read_json(&new_binding)?;
            revocation.validate_signed()?;
            new_binding.validate_signed()?;
            if !revocation
                .author_address
                .eq_ignore_ascii_case(&new_binding.author_address)
            {
                return Err("rotation artifacts have different authors".into());
            }
            if revocation.chain_id != new_binding.chain_id {
                return Err("rotation artifacts have different chain ids".into());
            }
            if revocation.key_id.eq_ignore_ascii_case(&new_binding.key_id) {
                return Err("rotation revocation and new binding name the same key".into());
            }
            let mut store = read_trust_store(&trust)?;
            revocation.apply_to_trust_store(&mut store)?;
            store.upsert(new_binding.to_trusted_key(None)?)?;
            fs::write(&trust, store.to_json_pretty()?)?;
            println!("trust: {}", trust.display());
            println!("revoked: {}", revocation.key_id);
            println!("active: {}", new_binding.key_id);
            Ok(ExitCode::SUCCESS)
        }
        Command::BundleCreate {
            seal,
            proof,
            out,
            ual,
            notes,
            trust,
            key_binding,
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
            let key_binding = match key_binding {
                Some(path) => Some(read_json::<PqcKeyBinding>(&path)?),
                None => None,
            };
            if let Some(store) = &trust_store {
                let key = store
                    .find(&proof.author_address, &proof.key_id)
                    .ok_or("proof key is not present in the trust store")?;
                match (&key_binding, &key.binding_sha256) {
                    (Some(binding), Some(expected)) => {
                        if !binding.binding_hash()?.eq_ignore_ascii_case(expected) {
                            return Err(
                                "key binding does not match the trust store entry".into()
                            );
                        }
                    }
                    (Some(_), None) => {
                        return Err(
                            "trust entry has no wallet-signed binding; import it with key-binding-trust first"
                                .into(),
                        )
                    }
                    (None, Some(_)) => {
                        return Err(
                            "trust entry was imported from a wallet-signed binding; pass --key-binding"
                                .into(),
                        )
                    }
                    (None, None) => {}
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
            let mut bundle = EvidenceBundle::new(seal, proof, ual, snapshot, notes)?;
            if let Some(binding) = key_binding {
                bundle = bundle.with_key_binding(binding)?;
            }
            let report = bundle.verify(&policy, trust_store.as_ref());
            if !report.is_valid {
                return Err(format!(
                    "refusing to write an invalid evidence bundle: {:?}",
                    report.errors
                )
                .into());
            }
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
        Command::BundleReport {
            bundle,
            trust,
            author,
            allow_unbound,
            out,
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
            let html = render_evidence_report(&bundle, &report, trust_store.as_ref())?;
            fs::write(&out, html)?;
            println!("report: {}", out.display());
            println!("valid: {}", report.is_valid);
            println!("bundleHash: {}", bundle.bundle_hash()?);
            if report.is_valid {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(2))
            }
        }
        Command::BundlePack {
            bundle,
            trust,
            author,
            allow_unbound,
            tsr,
            timestamp_meta,
            key,
            passphrase,
            out_dir,
            force,
        } => {
            let bundle_path = bundle;
            let metadata = fs::metadata(&bundle_path)?;
            if metadata.len() > MAX_JSON_BYTES {
                return Err(format!(
                    "{} is larger than the {} byte JSON limit",
                    bundle_path.display(),
                    MAX_JSON_BYTES
                )
                .into());
            }
            let bundle_bytes = fs::read(&bundle_path)?;
            let bundle: EvidenceBundle = serde_json::from_slice(&bundle_bytes)
                .map_err(|error| format!("{}: {error}", bundle_path.display()))?;
            let trust_store = match trust {
                Some(path) => Some(read_trust_store(&path)?),
                None => None,
            };
            let timestamp = match tsr {
                Some(tsr_path) => {
                    let meta_path = timestamp_meta.unwrap_or_else(|| {
                        let mut path = tsr_path.clone().into_os_string();
                        path.push(".json");
                        PathBuf::from(path)
                    });
                    let reply = fs::read(&tsr_path)?;
                    let meta: TimestampMetadata = read_json(&meta_path)?;
                    Some((reply, meta))
                }
                None => {
                    if timestamp_meta.is_some() {
                        return Err("--timestamp-meta requires --tsr".into());
                    }
                    None
                }
            };
            let timestamp = timestamp.as_ref().map(|(reply, meta)| PackTimestampRef {
                reply: reply.as_slice(),
                metadata: meta,
            });
            let signing_key = match key {
                Some(path) => Some(load_signing_key(&path, passphrase)?),
                None => {
                    if passphrase.is_some() {
                        return Err("--passphrase requires --key".into());
                    }
                    None
                }
            };
            let policy = VerificationPolicy {
                expected_author: author,
                require_key_binding: !allow_unbound,
                ..VerificationPolicy::default()
            };
            let report = bundle.verify(&policy, trust_store.as_ref());
            let pack = write_evidence_pack(
                &bundle,
                &bundle_bytes,
                &report,
                trust_store.as_ref(),
                timestamp,
                signing_key.as_ref(),
                &out_dir,
                force,
            )?;
            println!("pack: {}", pack.out_dir.display());
            println!("manifest: {}", pack.manifest.display());
            println!("files: {}", pack.files.len());
            println!("valid: {}", pack.valid);
            println!("timestamp: {}", pack.timestamp);
            println!("manifestSigned: {}", pack.manifest_signed);
            if let Some(key_id) = &pack.manifest_key_id {
                println!("manifestKeyId: {key_id}");
            }
            for error in &pack.errors {
                println!("error: {error}");
            }
            if pack.valid {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(2))
            }
        }
        Command::BundlePackVerify {
            dir,
            trust,
            author,
            allow_unbound,
            require_manifest_signature,
            json,
        } => {
            let trust_store = match trust {
                Some(path) => Some(read_trust_store(&path)?),
                None => None,
            };
            let policy = VerificationPolicy {
                expected_author: author,
                require_key_binding: !allow_unbound,
                ..VerificationPolicy::default()
            };
            let report = verify_evidence_pack(
                &dir,
                &policy,
                trust_store.as_ref(),
                require_manifest_signature,
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("pack: {}", report.pack_dir.display());
                println!("bundleHash: {}", report.bundle_hash);
                println!("bundleFileSha256: {}", report.bundle_file_sha256);
                println!("filesChecked: {}", report.files_checked);
                println!("timestamp: {}", report.timestamp);
                println!("manifestSigned: {}", report.manifest_signed);
                if let Some(key_id) = &report.manifest_key_id {
                    println!("manifestKeyId: {key_id}");
                }
                println!("valid: {}", report.valid);
                for error in &report.errors {
                    println!("error: {error}");
                }
            }
            if report.valid {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(2))
            }
        }
        Command::BundleTimestamp {
            bundle,
            tsa_url,
            out,
            meta,
            timeout_secs,
            force,
        } => {
            let meta_path = meta.unwrap_or_else(|| {
                let mut path = out.clone().into_os_string();
                path.push(".json");
                PathBuf::from(path)
            });
            if out.exists() && !force {
                return Err(format!(
                    "{} already exists; pass --force to overwrite",
                    out.display()
                )
                .into());
            }
            if meta_path.exists() && !force {
                return Err(format!(
                    "{} already exists; pass --force to overwrite",
                    meta_path.display()
                )
                .into());
            }
            let metadata = fs::metadata(&bundle)?;
            if metadata.len() > MAX_JSON_BYTES {
                return Err(format!(
                    "{} is larger than the {} byte bundle limit",
                    bundle.display(),
                    MAX_JSON_BYTES
                )
                .into());
            }
            let data = fs::read(&bundle)?;
            let runtime = new_runtime()?;
            let client = TimestampClient::new(&tsa_url, Duration::from_secs(timeout_secs.max(1)))?;
            let outcome = runtime.block_on(client.stamp(&data))?;
            fs::write(&out, &outcome.reply)?;
            fs::write(&meta_path, serde_json::to_string_pretty(&outcome.metadata)?)?;
            println!("tsr: {}", out.display());
            println!("meta: {}", meta_path.display());
            println!("imprint: sha256:{}", outcome.metadata.message_imprint);
            println!("nonce: {}", outcome.metadata.nonce);
            println!("status: {}", outcome.metadata.status);
            println!("granted: {}", outcome.metadata.granted);
            if let Some(gen_time) = &outcome.metadata.token_gen_time {
                println!("genTime: {gen_time}");
            }
            println!("token: {}", outcome.metadata.token_sha256);
            Ok(ExitCode::SUCCESS)
        }
        Command::BundleTimestampVerify {
            bundle,
            tsr,
            meta,
            tsa_ca,
            openssl_bin,
            json,
        } => {
            let metadata = fs::metadata(&bundle)?;
            if metadata.len() > MAX_JSON_BYTES {
                return Err(format!(
                    "{} is larger than the {} byte bundle limit",
                    bundle.display(),
                    MAX_JSON_BYTES
                )
                .into());
            }
            let data = fs::read(&bundle)?;
            let reply = fs::read(&tsr)?;
            let meta: TimestampMetadata = read_json(&meta)?;
            let imprint: [u8; 32] = sha2::Sha256::digest(&data).into();
            let nonce = u64::from_str_radix(meta.nonce.trim(), 16)
                .map_err(|error| format!("metadata nonce is not hexadecimal: {error}"))?;
            let parsed = verify_timestamp_reply(&reply, &imprint, Some(nonce))?;
            let token = parsed.token.as_deref().unwrap_or_default();
            let token_sha256 = format!("sha256:{}", hex::encode(sha2::Sha256::digest(token)));
            let reply_sha256 = format!("sha256:{}", hex::encode(sha2::Sha256::digest(&reply)));
            let mut errors = Vec::new();
            if !meta.digest_algorithm.eq_ignore_ascii_case("sha256") {
                errors.push("metadata digestAlgorithm is not sha256".to_string());
            }
            if !meta
                .message_imprint
                .eq_ignore_ascii_case(&hex::encode(imprint))
            {
                errors.push("metadata messageImprint does not match the bundle".to_string());
            }
            if !meta.reply_sha256.eq_ignore_ascii_case(&reply_sha256) {
                errors.push("metadata replySha256 does not match the .tsr file".to_string());
            }
            if !meta.token_sha256.eq_ignore_ascii_case(&token_sha256) {
                errors.push("metadata tokenSha256 does not match the token".to_string());
            }
            if meta.nonce != format!("{nonce:016x}") {
                errors.push("metadata nonce is not canonically encoded".to_string());
            }
            if meta.token_gen_time.as_deref()
                != parsed.tst_info.as_ref().map(|info| info.gen_time.as_str())
            {
                errors.push("metadata genTime does not match the token".to_string());
            }
            let mut token_signature_verified = false;
            if let Some(tsa_ca) = &tsa_ca {
                match verify_timestamp_with_openssl(&openssl_bin, &tsr, &bundle, tsa_ca) {
                    Ok(()) => token_signature_verified = true,
                    Err(error) => errors.push(error.to_string()),
                }
            }
            let report = serde_json::json!({
                "valid": errors.is_empty(),
                "bundle": bundle.display().to_string(),
                "tsr": tsr.display().to_string(),
                "imprint": format!("sha256:{}", hex::encode(imprint)),
                "nonce": format!("{nonce:016x}"),
                "status": parsed.status,
                "granted": parsed.granted(),
                "genTime": parsed.tst_info.as_ref().map(|info| info.gen_time.clone()),
                "policy": parsed.tst_info.as_ref().map(|info| info.policy.clone()),
                "serialNumber": parsed.tst_info.as_ref().map(|info| info.serial_number.clone()),
                "tokenSha256": token_sha256,
                "replySha256": reply_sha256,
                "tokenSignatureVerified": token_signature_verified,
                "tsaCa": tsa_ca.as_ref().map(|path| path.display().to_string()),
                "errors": errors,
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("imprint: sha256:{}", hex::encode(imprint));
                println!("nonce: {nonce:016x}");
                println!("status: {}", parsed.status);
                println!("granted: {}", parsed.granted());
                if let Some(info) = &parsed.tst_info {
                    println!("genTime: {}", info.gen_time);
                    println!("policy: {}", info.policy);
                }
                println!("token: {token_sha256}");
                if tsa_ca.is_some() {
                    println!("tokenSignatureVerified: {token_signature_verified}");
                }
                println!("valid: {}", errors.is_empty());
                for error in &errors {
                    println!("error: {error}");
                }
            }
            if errors.is_empty() {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(2))
            }
        }
        Command::BundleVerifyOnline {
            bundle,
            context_graph,
            proxy,
            timeout_secs,
            proxy_token,
            dkg_token,
            verify_seal,
            author_r,
            author_vs,
            private_root,
            json,
        } => {
            let bundle: EvidenceBundle = read_json(&bundle)?;
            let config = build_remote_config(&proxy, timeout_secs, proxy_token, dkg_token)?;
            let runtime = new_runtime()?;
            let binding = runtime.block_on(fetch_key_binding(
                &config,
                &context_graph,
                &bundle.proof.key_id,
            ))?;
            let revocation = runtime.block_on(fetch_key_revocation(
                &config,
                &context_graph,
                &bundle.proof.key_id,
            ))?;

            let mut errors = Vec::new();
            if !binding
                .author_address
                .eq_ignore_ascii_case(&bundle.seal.author_address)
            {
                errors.push("DKG key binding author does not match the bundle author".to_string());
            }
            let binding_matches = match &bundle.key_binding {
                Some(embedded) => match (embedded.binding_hash(), binding.binding_hash()) {
                    (Ok(embedded_hash), Ok(remote_hash)) => {
                        embedded_hash.eq_ignore_ascii_case(&remote_hash)
                    }
                    (Err(error), _) | (_, Err(error)) => {
                        errors.push(error.to_string());
                        false
                    }
                },
                None => {
                    errors.push("bundle does not embed its key binding".to_string());
                    false
                }
            };
            if !binding_matches {
                errors.push("embedded key binding differs from the DKG key binding".to_string());
            }
            let mut revoked_at = None;
            let mut revoked_before_proof = false;
            if let Some(revocation) = &revocation {
                if !revocation
                    .author_address
                    .eq_ignore_ascii_case(&bundle.seal.author_address)
                {
                    errors
                        .push("DKG revocation author does not match the bundle author".to_string());
                }
                revoked_at = Some(revocation.revoked_at.clone());
                match parse_rfc3339(&bundle.proof.created, "proof.created") {
                    Ok(created) => match revocation.revoked_at_time() {
                        Ok(revoked) => {
                            revoked_before_proof =
                                revoked <= created + time::Duration::seconds(300);
                        }
                        Err(error) => errors.push(error.to_string()),
                    },
                    Err(error) => errors.push(error.to_string()),
                }
                if revoked_before_proof {
                    errors.push(
                        "DKG revocation took effect before this proof was created".to_string(),
                    );
                }
            }

            let mut dkg_seal_report = None;
            let mut dkg_seal_valid = true;
            if verify_seal {
                let seal = bundle.seal.clone().normalize()?;
                let (r, vs) = match (author_r, author_vs) {
                    (Some(r), Some(vs)) => (r, vs),
                    (None, None) => {
                        let name = seal
                            .ka_name
                            .as_deref()
                            .ok_or("bundle seal has no kaName; pass --author-r and --author-vs")?;
                        let author_subject = bundle.seal.author_address.trim().to_string();
                        runtime.block_on(fetch_author_signature(
                            &config,
                            &context_graph,
                            &author_subject,
                            name,
                        ))?
                    }
                    _ => return Err("--author-r and --author-vs must be supplied together".into()),
                };
                let ka_number = ka_number_from_reserved(&seal.reserved_ka_id)?;
                let quads = runtime.block_on(fetch_ka_quads(
                    &config,
                    &context_graph,
                    &seal.author_address,
                    seal.chain_id,
                    ka_number,
                ))?;
                let mut private_roots = Vec::with_capacity(private_root.len());
                for root in &private_root {
                    private_roots.push(hex32_bytes(root, "privateRoot")?);
                }
                let (valid, dkg_report) =
                    verify_dkg_inputs(&seal, &quads, &private_roots, &r, &vs)?;
                dkg_seal_valid = valid;
                if let Some(dkg_errors) = dkg_report["errors"].as_array() {
                    for error in dkg_errors {
                        if let Some(error) = error.as_str() {
                            errors.push(format!("DKG seal: {error}"));
                        }
                    }
                }
                dkg_seal_report = Some((dkg_report, quads.len()));
            }

            let policy = VerificationPolicy {
                require_key_binding: false,
                ..VerificationPolicy::default()
            };
            let report = bundle.verify(&policy, None);
            if !report.is_valid {
                errors.extend(report.errors.clone());
            }
            let valid = report.is_valid && binding_matches && dkg_seal_valid && errors.is_empty();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "valid": valid,
                        "proofValid": report.proof.is_valid,
                        "bindingSource": "dkg",
                        "bindingMatchesBundle": binding_matches,
                        "bindingKeyId": binding.key_id,
                        "bindingHash": binding.binding_hash()?,
                        "bindingEip712Digest": binding.eip712_digest,
                        "revoked": revocation.is_some(),
                        "revokedAt": revoked_at,
                        "revokedBeforeProof": revoked_before_proof,
                        "dkgSeal": dkg_seal_report.as_ref().map(|(report, quads)| serde_json::json!({
                            "valid": dkg_seal_valid,
                            "quads": quads,
                            "report": report,
                        })),
                        "errors": errors,
                    }))?
                );
            } else {
                println!("valid: {valid}");
                println!("proofValid: {}", report.proof.is_valid);
                println!("bindingSource: dkg");
                println!("bindingMatchesBundle: {binding_matches}");
                println!("bindingKeyId: {}", binding.key_id);
                println!("revoked: {}", revocation.is_some());
                if let Some((dkg_report, quads)) = &dkg_seal_report {
                    println!("dkgSealValid: {dkg_seal_valid}");
                    println!("dkgMerkleRootValid: {}", dkg_report["merkleRootValid"]);
                    println!(
                        "dkgAuthorSignatureValid: {}",
                        dkg_report["authorSignatureValid"]
                    );
                    if let Some(root) = dkg_report["computedMerkleRoot"].as_str() {
                        println!("dkgComputedMerkleRoot: {root}");
                    }
                    if let Some(author) = dkg_report["recoveredAuthor"].as_str() {
                        println!("dkgRecoveredAuthor: {author}");
                    }
                    println!("dkgQuads: {quads}");
                }
                if let Some(revoked_at) = &revoked_at {
                    println!("revokedAt: {revoked_at}");
                    println!("revokedBeforeProof: {revoked_before_proof}");
                }
                for error in &errors {
                    println!("error: {error}");
                }
                println!("result: {}", if valid { "PASS" } else { "FAIL" });
            }
            if valid {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(2))
            }
        }
        Command::DkgVerify {
            seal,
            quads,
            author_r,
            author_vs,
            private_root,
            json,
        } => {
            let seal = read_json::<DkgSeal>(&seal)?.normalize()?;
            let quads = read_dkg_quads(&quads)?;
            let mut private_roots = Vec::with_capacity(private_root.len());
            for root in &private_root {
                private_roots.push(hex32_bytes(root, "privateRoot")?);
            }
            let attestation = DkgAuthorAttestation::new(
                &seal.merkle_root,
                &seal.author_address,
                u8::try_from(seal.scheme_version)
                    .map_err(|_| "schemeVersion does not fit uint8")?,
                &seal.reserved_ka_id,
                seal.chain_id,
                &seal.kav10_address,
            )?;
            let computed_digest = attestation.eip712_digest()?;
            let digest_ok = computed_digest.eq_ignore_ascii_case(&seal.eip712_digest);

            let mut errors = Vec::new();
            let computed_root =
                match pqc_dkg_signer::structured_merkle_root_v10(&quads, &private_roots) {
                    Ok(root) => {
                        let root = format!("0x{}", hex::encode(root));
                        if !root.eq_ignore_ascii_case(&seal.merkle_root) {
                            errors.push(
                                "recomputed V10 Merkle root does not match the seal".to_string(),
                            );
                        }
                        Some(root)
                    }
                    Err(error) => {
                        errors.push(error.to_string());
                        None
                    }
                };
            let merkle_ok = computed_root
                .as_deref()
                .is_some_and(|root| root.eq_ignore_ascii_case(&seal.merkle_root));
            if !digest_ok {
                errors.push("recomputed EIP-712 digest does not match the seal".to_string());
            }
            let (author_ok, recovered, author_error) = match (&author_r, &author_vs) {
                (Some(r), Some(vs)) => match attestation.recover_compact_signer(r, vs) {
                    Ok(address) => (true, Some(address), None),
                    Err(error) => (false, None, Some(error.to_string())),
                },
                _ => (
                    false,
                    None,
                    Some(
                        "compact author signature (--author-r/--author-vs) not supplied"
                            .to_string(),
                    ),
                ),
            };
            if let Some(error) = &author_error {
                errors.push(error.clone());
            }
            let valid = merkle_ok && digest_ok && author_ok && errors.is_empty();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "valid": valid,
                        "merkleRootValid": merkle_ok,
                        "computedMerkleRoot": computed_root,
                        "expectedMerkleRoot": seal.merkle_root,
                        "eip712DigestValid": digest_ok,
                        "computedEip712Digest": computed_digest,
                        "authorSignatureValid": author_ok,
                        "recoveredAuthor": recovered,
                        "errors": errors,
                    }))?
                );
            } else {
                println!("valid: {valid}");
                println!("merkleRootValid: {merkle_ok}");
                if let Some(root) = &computed_root {
                    println!("computedMerkleRoot: {root}");
                }
                println!("expectedMerkleRoot: {}", seal.merkle_root);
                println!("eip712DigestValid: {digest_ok}");
                println!("authorSignatureValid: {author_ok}");
                if let Some(recovered) = &recovered {
                    println!("recoveredAuthor: {recovered}");
                }
                for error in &errors {
                    println!("error: {error}");
                }
                println!("result: {}", if valid { "PASS" } else { "FAIL" });
            }
            if valid {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(2))
            }
        }
        Command::DkgVerifyOnline {
            seal,
            context_graph,
            proxy,
            timeout_secs,
            proxy_token,
            dkg_token,
            author_r,
            author_vs,
            private_root,
            json,
        } => {
            let seal_raw: DkgSeal = read_json(&seal)?;
            let author_subject = seal_raw.author_address.trim().to_string();
            let seal = seal_raw.normalize()?;
            let config = build_remote_config(&proxy, timeout_secs, proxy_token, dkg_token)?;
            let runtime = new_runtime()?;
            let (r, vs) = match (author_r, author_vs) {
                (Some(r), Some(vs)) => (r, vs),
                _ => {
                    let name = seal
                        .ka_name
                        .as_deref()
                        .ok_or("seal.kaName is required to fetch the _meta author signature")?;
                    runtime.block_on(fetch_author_signature(
                        &config,
                        &context_graph,
                        &author_subject,
                        name,
                    ))?
                }
            };
            let ka_number = ka_number_from_reserved(&seal.reserved_ka_id)?;
            let quads = runtime.block_on(fetch_ka_quads(
                &config,
                &context_graph,
                &seal.author_address,
                seal.chain_id,
                ka_number,
            ))?;
            let mut private_roots = Vec::with_capacity(private_root.len());
            for root in &private_root {
                private_roots.push(hex32_bytes(root, "privateRoot")?);
            }
            let (valid, report) = verify_dkg_inputs(&seal, &quads, &private_roots, &r, &vs)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("valid: {valid}");
                println!("merkleRootValid: {}", report["merkleRootValid"]);
                println!("computedMerkleRoot: {}", report["computedMerkleRoot"]);
                println!("expectedMerkleRoot: {}", report["expectedMerkleRoot"]);
                println!("eip712DigestValid: {}", report["eip712DigestValid"]);
                println!("authorSignatureValid: {}", report["authorSignatureValid"]);
                if !report["recoveredAuthor"].is_null() {
                    println!("recoveredAuthor: {}", report["recoveredAuthor"]);
                }
                if let Some(errors) = report["errors"].as_array() {
                    for error in errors {
                        println!("error: {error}");
                    }
                }
                println!("quads: {}", quads.len());
                println!("result: {}", if valid { "PASS" } else { "FAIL" });
            }
            if valid {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(2))
            }
        }
        Command::DkgVerifyOnchain {
            seal,
            rpc_url,
            storage_contract,
            expected_owner,
            expected_author,
            check_created_event,
            event_from_block,
            timeout_secs,
            json,
        } => {
            let seal = read_json::<DkgSeal>(&seal)?.normalize()?;
            let rpc_url =
                Url::parse(&rpc_url).map_err(|error| format!("invalid RPC URL: {error}"))?;
            if rpc_url.scheme() != "http" && rpc_url.scheme() != "https" {
                return Err("RPC URL must use http or https".into());
            }
            if !(1..=600).contains(&timeout_secs) {
                return Err("timeout_secs must be between 1 and 600".into());
            }
            let expected_owner = expected_owner.unwrap_or_else(|| seal.author_address.clone());
            let expected_author = expected_author.unwrap_or_else(|| seal.author_address.clone());
            let config = OnchainConfig {
                rpc_url,
                storage_contract,
                timeout: Duration::from_secs(timeout_secs),
            };
            let runtime = new_runtime()?;
            let report = runtime.block_on(verify_onchain(
                &config,
                seal.chain_id,
                &seal.reserved_ka_id,
                &seal.merkle_root,
                &expected_owner,
            ))?;
            let created_event = if check_created_event {
                Some(runtime.block_on(verify_created_event(
                    &config,
                    &seal.reserved_ka_id,
                    &seal.merkle_root,
                    &expected_author,
                    &event_from_block,
                ))?)
            } else {
                None
            };
            let event_valid = created_event
                .as_ref()
                .map(|event| event.is_valid())
                .unwrap_or(true);
            let valid = report.is_valid && event_valid;
            if json {
                if let Some(event) = &created_event {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "valid": valid,
                            "onchain": report,
                            "createdEvent": event,
                            "expectedAuthor": expected_author,
                        }))?
                    );
                } else {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                }
            } else {
                println!("valid: {valid}");
                println!("chainIdValid: {}", report.chain_id_ok);
                println!("rootValid: {}", report.root_ok);
                println!("ownerValid: {}", report.owner_ok);
                println!("expectedRoot: {}", report.expected_root);
                if let Some(root) = &report.latest_root {
                    println!("latestRoot: {root}");
                }
                println!("rootsCount: {}", report.roots_count);
                println!("expectedOwner: {}", report.expected_owner);
                println!("expectedAuthor: {expected_author}");
                if let Some(owner) = &report.owner {
                    println!("owner: {owner}");
                }
                if let Some(event) = &created_event {
                    println!("createdEventFound: {}", event.found);
                    println!("createdEventRootValid: {}", event.root_ok);
                    if let Some(root) = &event.event_root {
                        println!("createdEventRoot: {root}");
                    }
                    if let Some(hash) = &event.transaction_hash {
                        println!("createdEventTx: {hash}");
                    }
                    for error in &event.errors {
                        println!("createdEventError: {error}");
                    }
                }
                for error in &report.errors {
                    println!("error: {error}");
                }
                println!("result: {}", if valid { "PASS" } else { "FAIL" });
            }
            if valid {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(2))
            }
        }
        Command::DkgDigest { seal, typed_data } => {
            let seal = read_json::<DkgSeal>(&seal)?.normalize()?;
            let attestation = DkgAuthorAttestation::new(
                &seal.merkle_root,
                &seal.author_address,
                u8::try_from(seal.scheme_version)
                    .map_err(|_| "schemeVersion does not fit uint8")?,
                &seal.reserved_ka_id,
                seal.chain_id,
                &seal.kav10_address,
            )?;
            if let Some(path) = typed_data {
                fs::write(
                    &path,
                    serde_json::to_string_pretty(&attestation.typed_data()?)?,
                )?;
                println!("typedData: {}", path.display());
            }
            println!("eip712Digest: {}", attestation.eip712_digest()?);
            Ok(ExitCode::SUCCESS)
        }
        Command::BundlePublish {
            bundle,
            trust,
            context_graph,
            name,
            publish,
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
            run_publish_plan(plan, publish)
        }
        Command::KeyBindingPublish {
            binding,
            context_graph,
            name,
            ka_author,
            publish,
        } => {
            let binding: PqcKeyBinding = read_json(&binding)?;
            binding.validate_signed()?;
            let name = name.unwrap_or_else(|| default_key_binding_name(&binding.key_id));
            let mut plan = CompanionPlan::from_quads(
                &context_graph,
                name,
                binding.binding_hash()?,
                binding.subject(),
                binding.author_address.clone(),
                binding.quads()?,
            )?;
            if let Some(author) = ka_author {
                plan.author_address = normalize_address(&author, "kaAuthor")?;
            }
            run_publish_plan(plan, publish)
        }
        Command::KeyBindingRevokePublish {
            revocation,
            context_graph,
            name,
            ka_author,
            publish,
        } => {
            let revocation: PqcKeyRevocation = read_json(&revocation)?;
            revocation.validate_signed()?;
            let name = name.unwrap_or_else(|| {
                format!("{}-revoked", default_key_binding_name(&revocation.key_id))
            });
            let mut plan = CompanionPlan::from_quads(
                &context_graph,
                name,
                revocation.revocation_hash()?,
                revocation.subject(),
                revocation.author_address.clone(),
                revocation.quads()?,
            )?;
            if let Some(author) = ka_author {
                plan.author_address = normalize_address(&author, "kaAuthor")?;
            }
            run_publish_plan(plan, publish)
        }
        Command::Profiles => {
            for profile in supported_profiles() {
                println!("{}", profile.as_str());
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn verify_dkg_inputs(
    seal: &DkgSeal,
    quads: &[DkgQuadTerms],
    private_roots: &[[u8; 32]],
    author_r: &str,
    author_vs: &str,
) -> Result<(bool, serde_json::Value), Box<dyn std::error::Error>> {
    let attestation = DkgAuthorAttestation::new(
        &seal.merkle_root,
        &seal.author_address,
        u8::try_from(seal.scheme_version).map_err(|_| "schemeVersion does not fit uint8")?,
        &seal.reserved_ka_id,
        seal.chain_id,
        &seal.kav10_address,
    )?;
    let computed_digest = attestation.eip712_digest()?;
    let digest_ok = computed_digest.eq_ignore_ascii_case(&seal.eip712_digest);
    let mut errors = Vec::new();
    let computed_root = match pqc_dkg_signer::structured_merkle_root_v10(quads, private_roots) {
        Ok(root) => {
            let root = format!("0x{}", hex::encode(root));
            if !root.eq_ignore_ascii_case(&seal.merkle_root) {
                errors.push("recomputed V10 Merkle root does not match the seal".to_string());
            }
            Some(root)
        }
        Err(error) => {
            errors.push(error.to_string());
            None
        }
    };
    let merkle_ok = computed_root
        .as_deref()
        .is_some_and(|root| root.eq_ignore_ascii_case(&seal.merkle_root));
    if !digest_ok {
        errors.push("recomputed EIP-712 digest does not match the seal".to_string());
    }
    let (author_ok, recovered) = match attestation.recover_compact_signer(author_r, author_vs) {
        Ok(address) => (true, Some(address)),
        Err(error) => {
            errors.push(error.to_string());
            (false, None)
        }
    };
    let valid = merkle_ok && digest_ok && author_ok && errors.is_empty();
    let report = serde_json::json!({
        "valid": valid,
        "merkleRootValid": merkle_ok,
        "computedMerkleRoot": computed_root,
        "expectedMerkleRoot": seal.merkle_root,
        "eip712DigestValid": digest_ok,
        "computedEip712Digest": computed_digest,
        "authorSignatureValid": author_ok,
        "recoveredAuthor": recovered,
        "errors": errors,
    });
    Ok((valid, report))
}

fn build_remote_config(
    proxy: &str,
    timeout_secs: u64,
    proxy_token: Option<String>,
    dkg_token: Option<String>,
) -> Result<RemoteConfig, Box<dyn std::error::Error>> {
    let base_url = Url::parse(proxy).map_err(|error| format!("invalid proxy URL: {error}"))?;
    if base_url.scheme() != "http" && base_url.scheme() != "https" {
        return Err("proxy URL must use http or https".into());
    }
    if !(1..=600).contains(&timeout_secs) {
        return Err("timeout_secs must be between 1 and 600".into());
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
    let dkg_token = match dkg_token {
        Some(value) if !value.is_empty() => {
            if value.contains('\r') || value.contains('\n') {
                return Err("DKG bearer token must not contain CR/LF".into());
            }
            Some(Zeroizing::new(value))
        }
        _ => None,
    };
    if dkg_token.is_some() && proxy_token.is_some() {
        return Err("use either a proxy token or a direct DKG bearer token".into());
    }
    Ok(RemoteConfig {
        base_url,
        proxy_token,
        dkg_token,
        timeout: Duration::from_secs(timeout_secs),
    })
}

fn new_runtime() -> Result<tokio::runtime::Runtime, Box<dyn std::error::Error>> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("tokio runtime: {error}").into())
}

fn default_key_binding_name(key_id: &str) -> String {
    let hash = key_id.strip_prefix("sha256:").unwrap_or(key_id);
    format!("pqc-keybinding-{}", &hash[..hash.len().min(12)])
}

fn run_publish_plan(
    plan: CompanionPlan,
    options: PublishOptions,
) -> Result<ExitCode, Box<dyn std::error::Error>> {
    let proxy_url =
        Url::parse(&options.proxy).map_err(|error| format!("invalid proxy URL: {error}"))?;
    if proxy_url.scheme() != "http" && proxy_url.scheme() != "https" {
        return Err("companion publish requires an http:// or https:// proxy URL".into());
    }
    if !(1..=600).contains(&options.timeout_secs) {
        return Err("timeout_secs must be between 1 and 600".into());
    }
    if !(1..=3600).contains(&options.poll_interval_secs) {
        return Err("poll_interval_secs must be between 1 and 3600".into());
    }
    if !(1..=86400).contains(&options.wait_timeout_secs) {
        return Err("wait_timeout_secs must be between 1 and 86400".into());
    }
    let proxy_token = match options.proxy_token {
        Some(value) if !value.is_empty() => {
            if value.contains('\r') || value.contains('\n') {
                return Err("proxy token must not contain CR/LF".into());
            }
            Some(Zeroizing::new(value))
        }
        _ => None,
    };
    if options.dry_run {
        let urls = plan.urls(proxy_url.as_str());
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "proxy": proxy_url.as_str(),
                "plan": &plan,
                "urls": urls,
            }))?
        );
        return Ok(ExitCode::SUCCESS);
    }
    let config = PublishConfig {
        base_url: proxy_url,
        proxy_token,
        timeout: Duration::from_secs(options.timeout_secs),
        stage_only: options.stage_only,
        publish_async: options.publish_async,
        poll_interval: Duration::from_secs(options.poll_interval_secs),
        wait_timeout: Duration::from_secs(options.wait_timeout_secs),
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("tokio runtime: {error}"))?;
    let published = runtime.block_on(publish_plan(&plan, &config))?;
    println!("{}", serde_json::to_string_pretty(&published)?);
    Ok(ExitCode::SUCCESS)
}

fn required_passphrase(value: Option<String>) -> Result<String, Box<dyn std::error::Error>> {
    match value {
        Some(value) if !value.is_empty() => Ok(value),
        _ => Err("passphrase is required; set DKG_PQC_PASSPHRASE".into()),
    }
}

fn load_signing_key(
    path: &Path,
    passphrase: Option<String>,
) -> Result<PqcKeyPair, Box<dyn std::error::Error>> {
    if KeyFile::requires_passphrase(path)? {
        let passphrase = required_passphrase(passphrase)?;
        Ok(KeyFile::load(path, &passphrase)?)
    } else {
        Ok(KeyFile::load(path, "")?)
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

fn read_dkg_quads(path: &Path) -> Result<Vec<DkgQuadTerms>, Box<dyn std::error::Error>> {
    let value: serde_json::Value = read_json(path)?;
    if value.is_array() {
        return Ok(serde_json::from_value(value)?);
    }
    if value.get("subject").is_some() {
        return Ok(vec![serde_json::from_value(value)?]);
    }
    let array = value
        .get("quads")
        .or_else(|| value.pointer("/result/quads"))
        .cloned()
        .ok_or("expected a JSON array of quads or an object with a quads array")?;
    Ok(serde_json::from_value(array)?)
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

#[cfg(test)]
mod tests {
    use super::*;

    const NODE2_R: &str = "0xcf36405aac1afdc94103fdc56f5707fffb7f2d5fceaf6dfeaf6fb7570bfe85d7";
    const NODE2_VS: &str = "0x39bf70d20d3bc040ff1c8eae0a8f40c5159a833866f6e0eef69bef5f26c52dbc";

    fn node2_seal() -> DkgSeal {
        DkgSeal {
            context_graph_id:
                "0xEb4abA0eeB4eb377f2b79d80Cc96d179e7441431/rc19-publish-smoke-20260621-1913"
                    .to_string(),
            ka_name: Some("pqc-node2-20261205".to_string()),
            merkle_root: "0x4507f394519b73c047d3690872fff3a6f7756c947c1324a60da03453d044afa4"
                .to_string(),
            eip712_digest: "0xa282bb21e89db75d684f8437ca104ffd256bff9f97fd6f08f9370fa2972524fc"
                .to_string(),
            author_address: "0x54921FBEEAae7256acA1Abcd6777ec5aFDC37Ee4".to_string(),
            reserved_ka_id:
                "38252458053693477435263924017278401122976754230639063217601192479505260740608"
                    .to_string(),
            scheme_version: 1,
            chain_id: 84532,
            kav10_address: "0x835F921A0fC8D6365C34A0bB9b37D10C98C1B8c3".to_string(),
        }
    }

    fn node2_quads() -> Vec<DkgQuadTerms> {
        vec![DkgQuadTerms {
            subject: "<urn:pqc:node2:20261205:1>".to_string(),
            predicate: "<http://schema.org/name>".to_string(),
            object: "\"PQC node2 multi-node asset\"".to_string(),
        }]
    }

    #[test]
    fn dkg_verify_inputs_accepts_live_node2_vector() {
        let (valid, report) =
            verify_dkg_inputs(&node2_seal(), &node2_quads(), &[], NODE2_R, NODE2_VS).unwrap();
        assert!(valid, "{report}");
        assert_eq!(
            report["computedMerkleRoot"],
            "0x4507f394519b73c047d3690872fff3a6f7756c947c1324a60da03453d044afa4"
        );
        assert_eq!(
            report["recoveredAuthor"],
            "0x54921fbeeaae7256aca1abcd6777ec5afdc37ee4"
        );
    }

    #[test]
    fn dkg_verify_inputs_rejects_a_tampered_quad() {
        let mut quads = node2_quads();
        quads[0].object = "\"tampered\"".to_string();
        let (valid, report) =
            verify_dkg_inputs(&node2_seal(), &quads, &[], NODE2_R, NODE2_VS).unwrap();
        assert!(!valid, "{report}");
        assert_eq!(report["merkleRootValid"], false);
    }
}
