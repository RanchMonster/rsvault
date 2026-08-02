use std::sync::LazyLock;

use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce, aead::Aead};
use argon2::{Argon2, password_hash::SaltString};
use base64::Engine;
use rand::random;
#[derive(Debug)]
pub enum CryptoError {
    Argon2Error(argon2::Error),
    Base64Error(base64::DecodeError),
    AesGcmError(aes_gcm::Error),
    TryFromError(std::array::TryFromSliceError),
}
impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CryptoError::Argon2Error(e) => e.fmt(f),
            CryptoError::Base64Error(e) => e.fmt(f),
            CryptoError::AesGcmError(e) => e.fmt(f),
            CryptoError::TryFromError(e) => e.fmt(f),
        }
    }
}
impl From<argon2::Error> for CryptoError {
    fn from(e: argon2::Error) -> Self {
        CryptoError::Argon2Error(e)
    }
}
impl From<base64::DecodeError> for CryptoError {
    fn from(e: base64::DecodeError) -> Self {
        CryptoError::Base64Error(e)
    }
}
impl From<aes_gcm::Error> for CryptoError {
    fn from(e: aes_gcm::Error) -> Self {
        CryptoError::AesGcmError(e)
    }
}
impl From<std::array::TryFromSliceError> for CryptoError {
    fn from(e: std::array::TryFromSliceError) -> Self {
        CryptoError::TryFromError(e)
    }
}
impl std::error::Error for CryptoError {}
type Result<T> = std::result::Result<T, CryptoError>;
static HASHER: LazyLock<Argon2> = LazyLock::new(Argon2::default);
/// Derive a 256-bit key from a password using Argon2
///
/// # Arguments
///
/// password [String]: The password to derive the key from
/// salt [SaltString]: The salt to use for the Argon2 hash
pub(crate) fn derive_key(password: &str, salt: &SaltString) -> Result<Key<Aes256Gcm>> {
    let mut key = [0u8; 32];
    HASHER.hash_password_into(password.as_bytes(), salt.as_str().as_bytes(), &mut key)?;
    Ok(Key::<Aes256Gcm>::from(key))
}
/// Encrypt data with a key
///
/// # Arguments
///
/// key [Key<Aes256Gcm>]: The key to use for encryption
/// data [&[u8]]: The data to encrypt
pub(crate) fn encrypt_with_key(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new(<&Key<Aes256Gcm>>::try_from(key)?);
    let rand_data = random::<[u8; 32]>();
    let nonce = Nonce::try_from(&rand_data[..12])?;
    let text = cipher.encrypt(&nonce, data)?;
    Ok([nonce.as_slice(), &text].concat())
}
/// Decrypt data with a key
///
/// # Arguments
///
/// key [Key<Aes256Gcm>]: The key to use for decryption
/// data [&[u8]]: The data to decrypt
pub(crate) fn decrypt_with_key(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new(<&Key<Aes256Gcm>>::try_from(key)?);
    let nonce = Nonce::try_from(&data[..12])?;
    let text = data[12..].to_vec();
    Ok(cipher.decrypt(&nonce, text.as_slice())?)
}
pub(crate) fn generate_salt() -> SaltString {
    let salt: [u8; 16] = random();
    let encoded = base64::engine::general_purpose::STANDARD_NO_PAD.encode(salt);
    SaltString::from_b64(&encoded).expect("16 bytes of base64 is always a valid salt")
}
