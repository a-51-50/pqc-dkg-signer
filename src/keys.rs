use crate::error::{Result, SignerError};
use crate::types::{key_id_for, Profile, SIGNING_CONTEXT};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
#[cfg(feature = "slh-dsa-128s")]
use rand_core::{OsRng, RngCore};
use std::fmt;
use zeroize::Zeroizing;

#[cfg(feature = "slh-dsa-128s")]
use slh_dsa::{Sha2_128s, SigningKey as SlhSigningKey, VerifyingKey as SlhVerifyingKey};

/// An in-memory PQC key pair. Private key types implement zeroization in the
/// underlying crates; the enum's Debug implementation is redacted.
pub enum PqcKeyPair {
    MlDsa65 {
        public: ml_dsa_65::PublicKey,
        private: ml_dsa_65::PrivateKey,
    },
    #[cfg(feature = "slh-dsa-128s")]
    SlhDsa128s {
        public: SlhVerifyingKey<Sha2_128s>,
        private: SlhSigningKey<Sha2_128s>,
    },
}

impl fmt::Debug for PqcKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqcKeyPair")
            .field("profile", &self.profile().as_str())
            .field("key_id", &self.key_id())
            .field("private_key", &"<redacted>")
            .finish()
    }
}

impl PqcKeyPair {
    pub fn generate(profile: Profile) -> Result<Self> {
        match profile {
            Profile::MlDsa65 => {
                let (public, private) = ml_dsa_65::KG::try_keygen()
                    .map_err(|error| SignerError::Crypto(error.into()))?;
                Ok(Self::MlDsa65 { public, private })
            }
            Profile::SlhDsa128s => {
                #[cfg(feature = "slh-dsa-128s")]
                {
                    let mut sk_seed = [0u8; 16];
                    let mut sk_prf = [0u8; 16];
                    let mut pk_seed = [0u8; 16];
                    OsRng.fill_bytes(&mut sk_seed);
                    OsRng.fill_bytes(&mut sk_prf);
                    OsRng.fill_bytes(&mut pk_seed);
                    let private = SlhSigningKey::<Sha2_128s>::slh_keygen_internal(
                        &sk_seed, &sk_prf, &pk_seed,
                    );
                    let public_bytes = private.as_ref().to_bytes();
                    let public = SlhVerifyingKey::<Sha2_128s>::try_from(public_bytes.as_slice())
                        .map_err(|error| SignerError::Crypto(error.to_string()))?;
                    Ok(Self::SlhDsa128s { public, private })
                }
                #[cfg(not(feature = "slh-dsa-128s"))]
                {
                    Err(SignerError::UnsupportedProfile(
                        "slh-dsa-128s is not enabled in this build".to_string(),
                    ))
                }
            }
        }
    }

    pub fn from_parts(profile: Profile, public_key: &[u8], private_key: &[u8]) -> Result<Self> {
        match profile {
            Profile::MlDsa65 => {
                let public_bytes: [u8; 1952] = public_key.try_into().map_err(|_| {
                    SignerError::KeyFile("ML-DSA-65 public key must be 1952 bytes".to_string())
                })?;
                let private_bytes: [u8; 4032] = private_key.try_into().map_err(|_| {
                    SignerError::KeyFile("ML-DSA-65 private key must be 4032 bytes".to_string())
                })?;
                let public = ml_dsa_65::PublicKey::try_from_bytes(public_bytes)
                    .map_err(|error| SignerError::KeyFile(error.to_string()))?;
                let private = ml_dsa_65::PrivateKey::try_from_bytes(private_bytes)
                    .map_err(|error| SignerError::KeyFile(error.to_string()))?;
                Ok(Self::MlDsa65 { public, private })
            }
            Profile::SlhDsa128s => {
                #[cfg(feature = "slh-dsa-128s")]
                {
                    let public = SlhVerifyingKey::<Sha2_128s>::try_from(public_key)
                        .map_err(|error| SignerError::KeyFile(error.to_string()))?;
                    let private = SlhSigningKey::<Sha2_128s>::try_from(private_key)
                        .map_err(|error| SignerError::KeyFile(error.to_string()))?;
                    Ok(Self::SlhDsa128s { public, private })
                }
                #[cfg(not(feature = "slh-dsa-128s"))]
                {
                    let _ = (public_key, private_key);
                    Err(SignerError::UnsupportedProfile(
                        "slh-dsa-128s is not enabled in this build".to_string(),
                    ))
                }
            }
        }
    }

    pub const fn profile(&self) -> Profile {
        match self {
            Self::MlDsa65 { .. } => Profile::MlDsa65,
            #[cfg(feature = "slh-dsa-128s")]
            Self::SlhDsa128s { .. } => Profile::SlhDsa128s,
        }
    }

    pub fn public_key_bytes(&self) -> Vec<u8> {
        match self {
            Self::MlDsa65 { public, .. } => public.clone().into_bytes().to_vec(),
            #[cfg(feature = "slh-dsa-128s")]
            Self::SlhDsa128s { public, .. } => public.to_bytes().to_vec(),
        }
    }

    pub fn key_id(&self) -> String {
        key_id_for(self.profile(), &self.public_key_bytes())
    }

    pub fn private_key_bytes(&self) -> Zeroizing<Vec<u8>> {
        match self {
            Self::MlDsa65 { private, .. } => Zeroizing::new(private.clone().into_bytes().to_vec()),
            #[cfg(feature = "slh-dsa-128s")]
            Self::SlhDsa128s { private, .. } => Zeroizing::new(private.to_bytes().to_vec()),
        }
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::MlDsa65 { private, .. } => private
                .try_sign(message, SIGNING_CONTEXT)
                .map(|signature| signature.to_vec())
                .map_err(|error| SignerError::Crypto(error.to_string())),
            #[cfg(feature = "slh-dsa-128s")]
            Self::SlhDsa128s { private, .. } => private
                .try_sign_with_context(message, SIGNING_CONTEXT, None)
                .map(|signature| signature.to_bytes().to_vec())
                .map_err(|error| SignerError::Crypto(error.to_string())),
        }
    }

    pub fn verify(
        profile: Profile,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool> {
        match profile {
            Profile::MlDsa65 => {
                let public_bytes: [u8; 1952] = public_key.try_into().map_err(|_| {
                    SignerError::InvalidAttestation(
                        "ML-DSA-65 public key must be 1952 bytes".to_string(),
                    )
                })?;
                let signature_bytes: [u8; 3309] = signature.try_into().map_err(|_| {
                    SignerError::InvalidAttestation(
                        "ML-DSA-65 signature must be 3309 bytes".to_string(),
                    )
                })?;
                let public = ml_dsa_65::PublicKey::try_from_bytes(public_bytes)
                    .map_err(|error| SignerError::InvalidAttestation(error.to_string()))?;
                Ok(public.verify(message, &signature_bytes, SIGNING_CONTEXT))
            }
            Profile::SlhDsa128s => {
                #[cfg(feature = "slh-dsa-128s")]
                {
                    let public = SlhVerifyingKey::<Sha2_128s>::try_from(public_key)
                        .map_err(|error| SignerError::InvalidAttestation(error.to_string()))?;
                    let signature = slh_dsa::Signature::<Sha2_128s>::try_from(signature)
                        .map_err(|error| SignerError::InvalidAttestation(error.to_string()))?;
                    Ok(public
                        .try_verify_with_context(message, SIGNING_CONTEXT, &signature)
                        .is_ok())
                }
                #[cfg(not(feature = "slh-dsa-128s"))]
                {
                    let _ = (public_key, message, signature);
                    Err(SignerError::UnsupportedProfile(
                        "slh-dsa-128s is not enabled in this build".to_string(),
                    ))
                }
            }
        }
    }
}
