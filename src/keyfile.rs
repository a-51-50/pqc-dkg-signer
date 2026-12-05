use crate::error::{Result, SignerError};
use crate::keys::PqcKeyPair;
use crate::types::Profile;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use rand_core::{OsRng, RngCore};
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"DKGKEY01";
const DPAPI_MAGIC: &[u8; 8] = b"DKGKEYD1";
const FORMAT_VERSION: u8 = 1;
const DPAPI_VERSION: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const ARGON2_MEMORY_KIB: u32 = 64 * 1024;
const ARGON2_ITERATIONS: u32 = 3;
const ARGON2_PARALLELISM: u32 = 1;
const MAX_KEY_FILE_BYTES: u64 = 1024 * 1024;

/// Versioned encrypted key file:
///
/// ```text
/// magic[8] | version[1] | profile[1] | salt[16] | nonce[12]
/// | public_key_len[u32 LE] | public_key
/// | ciphertext_len[u32 LE] | ciphertext
/// ```
///
/// Argon2id derives a 256-bit key from the passphrase; AES-256-GCM encrypts
/// the raw private key. The header (including the public key) is authenticated
/// as associated data, so profile or public-key substitution fails closed.
#[derive(Debug, Clone)]
pub struct KeyFile;

impl KeyFile {
    pub fn save(path: &Path, keypair: &PqcKeyPair, passphrase: &str) -> Result<()> {
        if passphrase.is_empty() {
            return Err(SignerError::KeyFile(
                "passphrase must not be empty".to_string(),
            ));
        }
        let public_key = keypair.public_key_bytes();
        let private_key = keypair.private_key_bytes();
        let mut salt = [0u8; SALT_LEN];
        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce);

        let mut aad = Vec::with_capacity(128 + public_key.len());
        aad.extend_from_slice(MAGIC);
        aad.push(FORMAT_VERSION);
        aad.push(profile_byte(keypair.profile()));
        aad.extend_from_slice(&salt);
        aad.extend_from_slice(&nonce);
        aad.extend_from_slice(&(public_key.len() as u32).to_le_bytes());
        aad.extend_from_slice(&public_key);

        let mut derived = Zeroizing::new([0u8; KEY_LEN]);
        derive_key(passphrase, &salt, &mut derived)?;
        let cipher = Aes256Gcm::new_from_slice(derived.as_slice())
            .map_err(|error| SignerError::KeyFile(format!("AES init: {error}")))?;
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: private_key.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|error| SignerError::KeyFile(format!("encrypt: {error}")))?;

        let mut out = aad;
        out.extend_from_slice(&(ciphertext.len() as u32).to_le_bytes());
        out.extend_from_slice(&ciphertext);
        write_key_file(path, &out)?;
        Ok(())
    }

    pub fn load(path: &Path, passphrase: &str) -> Result<PqcKeyPair> {
        let bytes = read_key_file(path)?;
        if bytes.starts_with(DPAPI_MAGIC) {
            return parse_dpapi(&bytes);
        }
        if passphrase.is_empty() {
            return Err(SignerError::KeyFile(
                "passphrase must not be empty".to_string(),
            ));
        }
        let parsed = parse_header(&bytes)?;
        let mut derived = Zeroizing::new([0u8; KEY_LEN]);
        derive_key(passphrase, parsed.salt, &mut derived)?;
        let cipher = Aes256Gcm::new_from_slice(derived.as_slice())
            .map_err(|error| SignerError::KeyFile(format!("AES init: {error}")))?;
        let private_key = cipher
            .decrypt(
                Nonce::from_slice(parsed.nonce),
                Payload {
                    msg: parsed.ciphertext,
                    aad: parsed.aad,
                },
            )
            .map_err(|_| {
                SignerError::KeyFile(
                    "could not decrypt key file (wrong passphrase or tampered file)".to_string(),
                )
            })?;
        let private_key = Zeroizing::new(private_key);
        PqcKeyPair::from_parts(parsed.profile, parsed.public_key, private_key.as_slice())
    }

    /// Reads the non-secret public header. Useful for `key-id` without asking
    /// for the passphrase.
    pub fn read_public(path: &Path) -> Result<(Profile, Vec<u8>)> {
        let bytes = read_key_file(path)?;
        if bytes.starts_with(DPAPI_MAGIC) {
            let parsed = parse_dpapi_header(&bytes)?;
            return Ok((parsed.profile, parsed.public_key.to_vec()));
        }
        let parsed = parse_header(&bytes)?;
        Ok((parsed.profile, parsed.public_key.to_vec()))
    }

    /// Returns true when the key file is DPAPI-protected instead of
    /// passphrase-encrypted.
    pub fn is_dpapi(path: &Path) -> Result<bool> {
        Ok(read_key_file(path)?.starts_with(DPAPI_MAGIC))
    }

    /// True for passphrase-encrypted files; false for DPAPI files.
    pub fn requires_passphrase(path: &Path) -> Result<bool> {
        Ok(!Self::is_dpapi(path)?)
    }

    /// Re-encrypts an existing key under a new passphrase without changing the
    /// key pair or its key ID. The source file is left untouched; callers must
    /// remove it after verifying the new file.
    pub fn rekey(
        source: &Path,
        out: &Path,
        old_passphrase: &str,
        new_passphrase: &str,
    ) -> Result<PqcKeyPair> {
        if same_file(source, out) {
            return Err(SignerError::KeyFile(
                "source and destination are the same; rekey to a new file".to_string(),
            ));
        }
        if new_passphrase.is_empty() {
            return Err(SignerError::KeyFile(
                "new passphrase must not be empty".to_string(),
            ));
        }
        if old_passphrase == new_passphrase {
            return Err(SignerError::KeyFile(
                "new passphrase must differ from the old passphrase".to_string(),
            ));
        }
        let keypair = Self::load(source, old_passphrase)?;
        Self::save(out, &keypair, new_passphrase)?;
        let reloaded = match Self::load(out, new_passphrase) {
            Ok(reloaded) => reloaded,
            Err(error) => {
                let _ = fs::remove_file(out);
                return Err(error);
            }
        };
        if reloaded.key_id() != keypair.key_id() {
            let _ = fs::remove_file(out);
            return Err(SignerError::KeyFile(
                "rekeyed file did not preserve the key ID".to_string(),
            ));
        }
        Ok(keypair)
    }

    /// Writes a Windows DPAPI-protected key file. The public header stays
    /// readable for `key-id`; the private key and a duplicate header are
    /// protected by the OS user context.
    pub fn save_dpapi(path: &Path, keypair: &PqcKeyPair) -> Result<()> {
        let public_key = keypair.public_key_bytes();
        let private_key = keypair.private_key_bytes();
        let mut plaintext = Zeroizing::new(Vec::with_capacity(
            2 + 4 + public_key.len() + private_key.len(),
        ));
        plaintext.push(DPAPI_VERSION);
        plaintext.push(profile_byte(keypair.profile()));
        plaintext.extend_from_slice(&(public_key.len() as u32).to_le_bytes());
        plaintext.extend_from_slice(&public_key);
        plaintext.extend_from_slice(private_key.as_slice());
        let blob = crate::dpapi::protect(&plaintext)?;

        let mut out = Vec::with_capacity(8 + 2 + 4 + public_key.len() + 4 + blob.len());
        out.extend_from_slice(DPAPI_MAGIC);
        out.push(DPAPI_VERSION);
        out.push(profile_byte(keypair.profile()));
        out.extend_from_slice(&(public_key.len() as u32).to_le_bytes());
        out.extend_from_slice(&public_key);
        out.extend_from_slice(&(blob.len() as u32).to_le_bytes());
        out.extend_from_slice(&blob);
        write_key_file(path, &out)
    }

    /// Converts a passphrase-encrypted key into a DPAPI-protected key.
    pub fn protect_dpapi(source: &Path, out: &Path, passphrase: &str) -> Result<PqcKeyPair> {
        if same_file(source, out) {
            return Err(SignerError::KeyFile(
                "source and destination are the same; protect to a new file".to_string(),
            ));
        }
        let keypair = Self::load(source, passphrase)?;
        Self::save_dpapi(out, &keypair)?;
        let reloaded = match Self::load(out, "") {
            Ok(reloaded) => reloaded,
            Err(error) => {
                let _ = fs::remove_file(out);
                return Err(error);
            }
        };
        if reloaded.key_id() != keypair.key_id() {
            let _ = fs::remove_file(out);
            return Err(SignerError::KeyFile(
                "DPAPI-protected file did not preserve the key ID".to_string(),
            ));
        }
        Ok(keypair)
    }

    /// Converts a DPAPI-protected key back to a passphrase-encrypted file.
    pub fn unprotect_dpapi(source: &Path, out: &Path, new_passphrase: &str) -> Result<PqcKeyPair> {
        if same_file(source, out) {
            return Err(SignerError::KeyFile(
                "source and destination are the same; unprotect to a new file".to_string(),
            ));
        }
        if new_passphrase.is_empty() {
            return Err(SignerError::KeyFile(
                "new passphrase must not be empty".to_string(),
            ));
        }
        let keypair = Self::load(source, "")?;
        Self::save(out, &keypair, new_passphrase)?;
        let reloaded = match Self::load(out, new_passphrase) {
            Ok(reloaded) => reloaded,
            Err(error) => {
                let _ = fs::remove_file(out);
                return Err(error);
            }
        };
        if reloaded.key_id() != keypair.key_id() {
            let _ = fs::remove_file(out);
            return Err(SignerError::KeyFile(
                "exported file did not preserve the key ID".to_string(),
            ));
        }
        Ok(keypair)
    }
}

fn read_key_file(path: &Path) -> Result<Vec<u8>> {
    let metadata = fs::metadata(path)?;
    if metadata.len() > MAX_KEY_FILE_BYTES {
        return Err(SignerError::KeyFile(format!(
            "key file is larger than the {MAX_KEY_FILE_BYTES} byte limit"
        )));
    }
    Ok(fs::read(path)?)
}

fn write_key_file(path: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        // Restrict an existing file before truncating it, and create a new
        // file with 0600 from the first byte instead of chmod-ing afterwards.
        if path.exists() {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        fs::write(path, bytes)?;
    }
    restrict_permissions(path)?;
    Ok(())
}

/// Compares paths by their canonical parent plus file name, so `key.bin` and
/// `.\key.bin` cannot bypass the source/destination check when the destination
/// does not exist yet.
fn same_file(a: &Path, b: &Path) -> bool {
    match (normalized_path(a), normalized_path(b)) {
        (Some(a), Some(b)) => a == b,
        _ => a == b,
    }
}

fn normalized_path(path: &Path) -> Option<PathBuf> {
    let file_name = path.file_name()?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Some(fs::canonicalize(parent).ok()?.join(file_name))
}

#[cfg(unix)]
fn restrict_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut permissions = fs::metadata(path)?.permissions();
    permissions.set_mode(0o600);
    fs::set_permissions(path, permissions)?;
    Ok(())
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &Path) -> Result<()> {
    // Windows inherits the directory ACL. Keep the key in a user-protected
    // directory; a future release can add a DPAPI/CNG-backed key source.
    Ok(())
}

struct ParsedHeader<'a> {
    profile: Profile,
    salt: &'a [u8],
    nonce: &'a [u8],
    public_key: &'a [u8],
    aad: &'a [u8],
    ciphertext: &'a [u8],
}

fn parse_header(bytes: &[u8]) -> Result<ParsedHeader<'_>> {
    let fixed_len = MAGIC.len() + 1 + 1 + SALT_LEN + NONCE_LEN;
    if bytes.len() < fixed_len + 4 + 4 {
        return Err(SignerError::KeyFile("key file is truncated".to_string()));
    }
    if &bytes[..MAGIC.len()] != MAGIC {
        return Err(SignerError::KeyFile("bad key file magic".to_string()));
    }
    let version = bytes[MAGIC.len()];
    if version != FORMAT_VERSION {
        return Err(SignerError::KeyFile(format!(
            "unsupported key file version {version}"
        )));
    }
    let profile = profile_from_byte(bytes[MAGIC.len() + 1])?;
    let mut offset = MAGIC.len() + 2;
    let salt = &bytes[offset..offset + SALT_LEN];
    offset += SALT_LEN;
    let nonce = &bytes[offset..offset + NONCE_LEN];
    offset += NONCE_LEN;

    if bytes.len() < offset + 4 {
        return Err(SignerError::KeyFile("key file is truncated".to_string()));
    }
    let public_key_len = u32::from_le_bytes(
        bytes[offset..offset + 4]
            .try_into()
            .map_err(|_| SignerError::KeyFile("bad public key length".to_string()))?,
    ) as usize;
    offset += 4;
    if bytes.len() < offset + public_key_len + 4 {
        return Err(SignerError::KeyFile(
            "key file public key section is truncated".to_string(),
        ));
    }
    let public_key = &bytes[offset..offset + public_key_len];
    offset += public_key_len;
    let aad = &bytes[..offset];
    let ciphertext_len = u32::from_le_bytes(
        bytes[offset..offset + 4]
            .try_into()
            .map_err(|_| SignerError::KeyFile("bad ciphertext length".to_string()))?,
    ) as usize;
    offset += 4;
    if bytes.len() != offset + ciphertext_len {
        return Err(SignerError::KeyFile(
            "key file ciphertext length mismatch".to_string(),
        ));
    }
    let ciphertext = &bytes[offset..];

    if public_key.len() != profile.public_key_len() {
        return Err(SignerError::KeyFile(format!(
            "public key length {} does not match profile {}",
            public_key.len(),
            profile.as_str()
        )));
    }
    if ciphertext.len() < profile.private_key_len() + 16 {
        return Err(SignerError::KeyFile(
            "ciphertext is too short for the selected profile".to_string(),
        ));
    }
    Ok(ParsedHeader {
        profile,
        salt,
        nonce,
        public_key,
        aad,
        ciphertext,
    })
}

struct DpapiHeader<'a> {
    profile: Profile,
    public_key: &'a [u8],
    blob: &'a [u8],
}

fn parse_dpapi_header(bytes: &[u8]) -> Result<DpapiHeader<'_>> {
    let fixed = DPAPI_MAGIC.len() + 1 + 1 + 4;
    if bytes.len() < fixed + 4 {
        return Err(SignerError::KeyFile(
            "DPAPI key file is truncated".to_string(),
        ));
    }
    if &bytes[..DPAPI_MAGIC.len()] != DPAPI_MAGIC {
        return Err(SignerError::KeyFile("bad DPAPI key file magic".to_string()));
    }
    if bytes[DPAPI_MAGIC.len()] != DPAPI_VERSION {
        return Err(SignerError::KeyFile(format!(
            "unsupported DPAPI key file version {}",
            bytes[DPAPI_MAGIC.len()]
        )));
    }
    let profile = profile_from_byte(bytes[DPAPI_MAGIC.len() + 1])?;
    let public_len = u32::from_le_bytes(
        bytes[DPAPI_MAGIC.len() + 2..fixed]
            .try_into()
            .map_err(|_| SignerError::KeyFile("bad DPAPI public key length".to_string()))?,
    ) as usize;
    let public_start = fixed;
    let public_end = public_start
        .checked_add(public_len)
        .ok_or_else(|| SignerError::KeyFile("DPAPI public key length overflow".to_string()))?;
    if public_end
        .checked_add(4)
        .is_none_or(|end| end > bytes.len())
    {
        return Err(SignerError::KeyFile(
            "DPAPI public key section is truncated".to_string(),
        ));
    }
    let public_key = &bytes[public_start..public_end];
    if public_key.len() != profile.public_key_len() {
        return Err(SignerError::KeyFile(format!(
            "DPAPI public key length {} does not match profile {}",
            public_key.len(),
            profile.as_str()
        )));
    }
    let blob_len = u32::from_le_bytes(
        bytes[public_end..public_end + 4]
            .try_into()
            .map_err(|_| SignerError::KeyFile("bad DPAPI blob length".to_string()))?,
    ) as usize;
    let blob_start = public_end + 4;
    let blob_end = blob_start
        .checked_add(blob_len)
        .ok_or_else(|| SignerError::KeyFile("DPAPI blob length overflow".to_string()))?;
    if blob_end != bytes.len() {
        return Err(SignerError::KeyFile(
            "DPAPI blob length mismatch".to_string(),
        ));
    }
    Ok(DpapiHeader {
        profile,
        public_key,
        blob: &bytes[blob_start..],
    })
}

fn parse_dpapi(bytes: &[u8]) -> Result<PqcKeyPair> {
    let header = parse_dpapi_header(bytes)?;
    let plaintext = crate::dpapi::unprotect(header.blob)?;
    let plaintext = plaintext.as_slice();
    let fixed = 2 + 4;
    if plaintext.len() < fixed {
        return Err(SignerError::KeyFile(
            "DPAPI plaintext is truncated".to_string(),
        ));
    }
    if plaintext[0] != DPAPI_VERSION {
        return Err(SignerError::KeyFile(
            "DPAPI plaintext version mismatch".to_string(),
        ));
    }
    let profile = profile_from_byte(plaintext[1])?;
    if profile != header.profile {
        return Err(SignerError::KeyFile(
            "DPAPI plaintext profile does not match the header".to_string(),
        ));
    }
    let public_len = u32::from_le_bytes(
        plaintext[2..fixed]
            .try_into()
            .map_err(|_| SignerError::KeyFile("bad DPAPI plaintext length".to_string()))?,
    ) as usize;
    let public_end = fixed
        .checked_add(public_len)
        .ok_or_else(|| SignerError::KeyFile("DPAPI plaintext length overflow".to_string()))?;
    if public_end > plaintext.len() {
        return Err(SignerError::KeyFile(
            "DPAPI plaintext public key is truncated".to_string(),
        ));
    }
    let public_key = &plaintext[fixed..public_end];
    if public_key != header.public_key {
        return Err(SignerError::KeyFile(
            "DPAPI plaintext public key does not match the header".to_string(),
        ));
    }
    let private_key = &plaintext[public_end..];
    if private_key.len() != profile.private_key_len() {
        return Err(SignerError::KeyFile(format!(
            "DPAPI private key length {} does not match profile {}",
            private_key.len(),
            profile.as_str()
        )));
    }
    PqcKeyPair::from_parts(profile, public_key, private_key)
}

fn derive_key(passphrase: &str, salt: &[u8], out: &mut [u8; KEY_LEN]) -> Result<()> {
    let params = Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_ITERATIONS,
        ARGON2_PARALLELISM,
        Some(KEY_LEN),
    )
    .map_err(|error| SignerError::KeyFile(format!("Argon2 params: {error}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, out)
        .map_err(|error| SignerError::KeyFile(format!("Argon2: {error}")))
}

const fn profile_byte(profile: Profile) -> u8 {
    match profile {
        Profile::MlDsa65 => 1,
        Profile::SlhDsa128s => 2,
    }
}

fn profile_from_byte(byte: u8) -> Result<Profile> {
    match byte {
        1 => Ok(Profile::MlDsa65),
        2 => {
            #[cfg(feature = "slh-dsa-128s")]
            {
                Ok(Profile::SlhDsa128s)
            }
            #[cfg(not(feature = "slh-dsa-128s"))]
            {
                Err(SignerError::UnsupportedProfile(
                    "key file uses slh-dsa-128s, but this build does not enable it".to_string(),
                ))
            }
        }
        other => Err(SignerError::KeyFile(format!(
            "unknown key profile byte {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_file_rejects_oversized_input_without_reading_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("huge.bin");
        std::fs::write(&path, vec![0u8; MAX_KEY_FILE_BYTES as usize + 1]).unwrap();
        assert!(KeyFile::load(&path, "passphrase").is_err());
        assert!(KeyFile::read_public(&path).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn key_file_is_created_with_0600() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key.bin");
        let keypair = PqcKeyPair::generate(Profile::MlDsa65).unwrap();
        KeyFile::save(&path, &keypair, "passphrase").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
