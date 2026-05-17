use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Deserializer};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Errors returned while parsing shared Mirage secrets.
#[derive(Debug, Error)]
pub enum SecretError {
    /// The decoded secret is shorter than the minimum HMAC key length.
    #[error("secret must be at least 32 bytes after decoding")]
    TooShort,
    /// The input is not valid base64.
    #[error("secret is not valid base64: {0}")]
    Base64(#[from] base64::DecodeError),
}

/// Shared HMAC secret used for Bearer token generation.
#[derive(Clone, ZeroizeOnDrop)]
pub struct Secret(Vec<u8>);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Secret")
            .field("len", &self.0.len())
            .finish()
    }
}

impl Secret {
    /// Parse a base64-encoded secret.
    pub fn from_base64(input: &str) -> Result<Self, SecretError> {
        let mut bytes = STANDARD.decode(input.trim())?;
        let secret = Self::from_bytes(bytes.clone());
        bytes.zeroize();
        secret
    }

    /// Build a secret from raw bytes.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, SecretError> {
        if bytes.len() < 32 {
            return Err(SecretError::TooShort);
        }
        Ok(Self(bytes))
    }

    /// Expose key material to the HMAC implementation.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

pub(crate) fn deserialize_secret<'de, D>(deserializer: D) -> Result<Secret, D::Error>
where
    D: Deserializer<'de>,
{
    let mut raw = String::deserialize(deserializer)?;
    let secret = Secret::from_base64(&raw).map_err(serde::de::Error::custom);
    raw.zeroize();
    secret
}
