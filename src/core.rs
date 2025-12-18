use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit},
};
use argon2::{self, Argon2, PasswordHasher, password_hash::SaltString};
use rand::random;
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;
static HASHER: LazyLock<Argon2> = LazyLock::new(|| Argon2::default());

/// # A vault entry
///
/// This is a struct that represents a single entry in a vault.
/// It contains the title of the entry, the username, the encrypted key, and the encrypted password.
///
/// # Fields
/// * `title` [String]: The title of the entry
/// * `username` [String]: The username of the entry
/// * `encrypted_key` [Vec<u8>]: The encrypted key of the entry
/// * `encrypted_password` [Vec<u8>]: The encrypted password of the entry
#[derive(Serialize, Deserialize)]
pub struct VaultEntry {
    pub username: String,
    pub encrypted_key: Vec<u8>,
    pub encrypted_password: Vec<u8>,
}

/// Derive a 256-bit key from a password using Argon2
///
/// # Arguments
///
/// password [String]: The password to derive the key from
/// salt [SaltString]: The salt to use for the Argon2 hash
fn derive_key(password: &str, salt: &SaltString) -> Key<Aes256Gcm> {
    let hash = HASHER.hash_password(password.as_bytes(), salt).unwrap();
    let mut key = [0u8; 32];
    key.copy_from_slice(hash.serialize().as_bytes());
    Key::<Aes256Gcm>::from(key)
}
/// Encrypt data with a key
///
/// # Arguments
///
/// key [Key<Aes256Gcm>]: The key to use for encryption
/// data [&[u8]]: The data to encrypt
fn encrypt_with_key(key: &Key<Aes256Gcm>, data: &[u8]) -> Result<Vec<u8>, aes_gcm::Error> {
    let cipher = Aes256Gcm::new(key.into());
    let rand_data = random::<[u8; 32]>();
    let nonce = Nonce::from_slice(&rand_data);
    let text = cipher.encrypt(nonce, data)?;
    Ok([nonce.as_slice(), &text].concat())
}
/// Decrypt data with a key
///
/// # Arguments
///
/// key [Key<Aes256Gcm>]: The key to use for decryption
/// data [&[u8]]: The data to decrypt
fn decrypt_with_key(key: &Key<Aes256Gcm>, data: &[u8]) -> Result<Vec<u8>, aes_gcm::Error> {
    let cipher = Aes256Gcm::new(key.into());
    let nonce = Nonce::from_slice(&data[..12]);
    let text = data[12..].to_vec();
    cipher.decrypt(nonce, text.as_slice())
}

pub fn set_master_password(
    _old_password: &str,
    _new_password: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    todo!("Go through and decrypt all entries and encrypt them with the new password");
}
pub fn get_entries() -> Result<Vec<VaultEntry>, Box<dyn std::error::Error>> {
    todo!("Read entries from the vault");
}
