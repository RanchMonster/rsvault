use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit, OsRng},
};
use argon2::{self, Argon2, PasswordHasher, password_hash::SaltString};

use base64::Engine;
use rand::random;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self},
    ops::AddAssign,
    path::Path,
    sync::LazyLock,
};

use crate::{encryption_error, error::VaultError, io_error, unexpected_error};
static HASHER: LazyLock<Argon2> = LazyLock::new(|| Argon2::default());
macro_rules! salt_string {
    ($salt:expr) => {
        encryption_error!(SaltString::from_b64(&unexpected_error!(String::from_utf8(
            $salt
        ))))
    };
}
/// # A vault entry
///
/// This is a struct that represents a single entry in a vault.
/// It contains the title of the entry, the username, the encrypted key, and the encrypted password.
///
/// # Fields
/// * `username` [String]: The username of the entry
/// * `password` [Vec<u8>]: The encrypted password of the entry
/// * `title` [Option<String>]: The title of the entry
/// * `url` [Option<String>]: The url of the entry
///
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct VaultEntry {
    username: String,
    password: Vec<u8>, // This gets encrypted when saved
    title: Option<String>,
    url: Option<String>,
}
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Vault {
    entries: Vec<VaultEntry>,
    master_salt: Vec<u8>,
}
impl Vault {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            master_salt: Vec::new(),
        }
    }
    #[inline]
    pub fn add_entry<S: AsRef<str>>(
        &mut self,
        title: Option<S>,
        url: Option<S>,
        username: S,
        password: S,
    ) {
        self.entries.push(VaultEntry {
            username: username.as_ref().to_string(),
            password: password.as_ref().as_bytes().to_vec(),
            title: title.map(|t| t.as_ref().to_string()),
            url: url.map(|u| u.as_ref().to_string()),
        });
    }
    pub fn save_to_file<P: AsRef<Path>>(
        self,
        path: P,
        master_password: &str,
    ) -> Result<(), VaultError> {
        let entries = self.entries;
        let salt = SaltString::generate(&mut OsRng);
        let new_master_key = encryption_error!(derive_key(master_password, &salt));
        let entries = entries
            .into_par_iter()
            .map(|mut entry| {
                entry.password =
                    encryption_error!(encrypt_with_key(&new_master_key, &entry.password));
                Ok(entry)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let vault_entry = unexpected_error!(postcard::to_stdvec(&Vault {
            entries,
            master_salt: salt.as_str().as_bytes().to_vec(),
        }));
        io_error!(fs::write(path, vault_entry));
        Ok(())
    }
    pub fn load_from_file<P: AsRef<Path>>(
        path: P,
        master_password: &str,
    ) -> Result<Self, VaultError> {
        let contents = io_error!(fs::read(path));
        let vault = unexpected_error!(postcard::from_bytes::<Vault>(&contents));
        let master_salt = vault.master_salt;
        let master_key = encryption_error!(derive_key(master_password, &salt_string!(master_salt)))
            .as_slice()
            .to_vec();
        let entries = vault.entries;
        let entries = entries
            .into_par_iter()
            .map(|mut entry| {
                entry.password = encryption_error!(decrypt_with_key(&master_key, &entry.password));
                Ok(entry)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let vault = Vault {
            entries,
            master_salt: vec![],
        }; // new salt will be generated on save
        Ok(vault)
    }
    #[inline]
    pub fn get_entry_by_title<'a>(&'a self, title: &str) -> Vec<&'a VaultEntry> {
        self.entries
            .par_iter()
            .filter(|entry| {
                if let Some(t) = entry.title.as_ref() {
                    t == title
                } else {
                    false
                }
            })
            .collect::<Vec<&'a VaultEntry>>()
    }
    #[inline]
    pub fn get_entry_by_url<'a>(&'a self, url: &str) -> Vec<&'a VaultEntry> {
        self.entries
            .par_iter()
            .filter(|entry| {
                if let Some(u) = entry.url.as_ref() {
                    u == url
                } else {
                    false
                }
            })
            .collect::<Vec<&'a VaultEntry>>()
    }
    #[inline]
    pub fn get_entry_by_username<'a>(&'a self, username: &str) -> Vec<&'a VaultEntry> {
        self.entries
            .par_iter()
            .filter(|entry| entry.username == username)
            .collect::<Vec<&'a VaultEntry>>()
    }
    #[inline]
    pub fn get_entry_by_password<'a>(&'a self, password: &str) -> Vec<&'a VaultEntry> {
        self.entries
            .par_iter()
            .filter(|entry| entry.password == password.as_bytes())
            .collect::<Vec<&'a VaultEntry>>()
    }
    #[inline]
    pub fn generate_secure_password() -> String {
        let bytes = random::<[u8; 32]>();
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }
}

impl AddAssign for Vault {
    fn add_assign(&mut self, rhs: Self) {
        self.entries.extend(rhs.entries);
    }
}

/// Derive a 256-bit key from a password using Argon2
///
/// # Arguments
///
/// password [String]: The password to derive the key from
/// salt [SaltString]: The salt to use for the Argon2 hash
fn derive_key(
    password: &str,
    salt: &SaltString,
) -> Result<Key<Aes256Gcm>, argon2::password_hash::Error> {
    let hash = HASHER.hash_password(password.as_bytes(), salt)?;
    let mut key = [0u8; 32];
    key.copy_from_slice(hash.serialize().as_bytes());
    Ok(Key::<Aes256Gcm>::from(key))
}
/// Encrypt data with a key
///
/// # Arguments
///
/// key [Key<Aes256Gcm>]: The key to use for encryption
/// data [&[u8]]: The data to encrypt
fn encrypt_with_key(key: &[u8], data: &[u8]) -> Result<Vec<u8>, aes_gcm::Error> {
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
fn decrypt_with_key(key: &[u8], data: &[u8]) -> Result<Vec<u8>, aes_gcm::Error> {
    let cipher = Aes256Gcm::new(key.into());
    let nonce = Nonce::from_slice(&data[..12]);
    let text = data[12..].to_vec();
    cipher.decrypt(nonce, text.as_slice())
}
