#[cfg(not(any(
    target_arch = "wasm32",
    target_os = "linux",
    target_os = "macos",
    target_os = "windows"
)))]
compile_error!("unsupported target");
pub mod crypto;
pub mod storage;
use std::str::FromStr;

pub use storage::Vault;
use uuid::Uuid;
#[cfg(target_arch = "wasm32")]
pub mod wasm;

use base64::Engine;
use rand::random;

use crate::{crypto::CryptoError, storage::VaultError};
#[derive(Debug)]
pub enum Error {
    Crypto(CryptoError),
    Vault(VaultError),
    Uuid(uuid::Error),
    Utf8(std::string::FromUtf8Error),
    Base64(base64::DecodeError),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Crypto(e) => e.fmt(f),
            Error::Vault(e) => e.fmt(f),
            Error::Uuid(e) => e.fmt(f),
            Error::Utf8(e) => e.fmt(f),
            Error::Base64(e) => e.fmt(f),
        }
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Crypto(e) => Some(e),
            Error::Vault(e) => Some(e.0.as_ref()),
            Error::Uuid(e) => Some(e),
            Error::Utf8(e) => Some(e),
            Error::Base64(e) => Some(e),
        }
    }
}
impl From<CryptoError> for Error {
    fn from(e: CryptoError) -> Self {
        Error::Crypto(e)
    }
}
impl From<VaultError> for Error {
    fn from(e: VaultError) -> Self {
        Error::Vault(e)
    }
}
impl From<uuid::Error> for Error {
    fn from(e: uuid::Error) -> Self {
        Error::Uuid(e)
    }
}
impl From<std::string::FromUtf8Error> for Error {
    fn from(e: std::string::FromUtf8Error) -> Self {
        Error::Utf8(e)
    }
}
impl From<base64::DecodeError> for Error {
    fn from(e: base64::DecodeError) -> Self {
        Error::Base64(e)
    }
}
type Result<T> = std::result::Result<T, Error>;
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Tag(String); // Represents a tag for a entry in the vault
// Represents a single entry in the vault
impl std::fmt::Display for Tag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AccountId(Uuid);
impl std::fmt::Display for AccountId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}
impl FromStr for AccountId {
    type Err = uuid::Error;
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        Ok(AccountId(Uuid::parse_str(s)?))
    }
}
pub struct Password(pub(crate) Vec<u8>); // encrypted password in the database
impl Password {
    pub fn decode(&self, key: &[u8]) -> Result<String> {
        let decrypted = crypto::decrypt_with_key(key, &self.0)?;
        Ok(String::from_utf8(decrypted)?)
    }
    /// Encode the encrypted password as a base64 string
    /// (this is useful for storing in the abstracted storage layer)
    pub fn as_b64(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(&self.0)
    }
    pub fn from_b64(s: &str) -> Result<Self> {
        let bytes = base64::engine::general_purpose::STANDARD.decode(s)?;
        Ok(Password(bytes))
    }
}

pub struct Account {
    pub id: AccountId,
    pub username: String,
    pub url: Option<String>,
    pub password: Password,
    pub title: Option<String>,
    pub tags: Vec<Tag>,
}

pub fn generate_secure_password() -> String {
    let bytes = random::<[u8; 32]>();
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

pub async fn init_vault() -> Result<Box<dyn Vault>> {
    #[cfg(target_arch = "wasm32")]
    {
        use crate::storage::webstorage::WebVault;
        let vault = Box::new(WebVault::init().await.map_err(VaultError::from)?);
        return Ok(vault);
    }
    panic!("This platform is currently unsupported")
}
