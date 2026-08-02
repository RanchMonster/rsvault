#[cfg(target_arch = "wasm32")]
pub mod webstorage;
use crate::Password;
use crate::{Account, AccountId, Tag};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
pub struct SearchQuery {
    pub username: Option<String>,
    pub tags: Option<Vec<Tag>>,
    pub url: Option<String>,
    pub title: Option<String>,
}
pub trait IntoVaultError: std::error::Error {
    fn into_vault_error(self) -> VaultError;
}
impl<T> IntoVaultError for T
where
    T: std::error::Error + 'static,
{
    fn into_vault_error(self) -> VaultError {
        VaultError(Box::new(self))
    }
}

#[derive(Debug)]
pub struct VaultError(pub(crate) Box<dyn IntoVaultError>);
impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}
impl<T: IntoVaultError + 'static> From<T> for VaultError {
    fn from(e: T) -> Self {
        VaultError(Box::new(e))
    }
}

#[async_trait(?Send)]
pub trait Vault {
    async fn get_accounts(&self) -> Vec<Account>;
    async fn search_accounts(&self, query: &SearchQuery) -> Vec<Account>;
    /// Insert a new account into the vault with the given username and password
    async fn insert_account(
        &self,
        username: String,
        password: Password,
        url: Option<String>,
        title: Option<String>,
    ) -> AccountId;
    async fn tag_account(&mut self, id: AccountId, tag: Tag) -> Result<(), VaultError>;
    async fn get_tags(&self) -> Result<Vec<Tag>, VaultError>;
    async fn remove_account(&mut self, id: AccountId) -> Result<(), VaultError>;
    async fn remove_tag(&mut self, account_id: AccountId, tag: Tag) -> Result<(), VaultError>;
    async fn delete_tag(&mut self, tag: Tag) -> Result<(), VaultError>;
    async fn get_account(&self, id: AccountId) -> Result<Option<Account>, VaultError>;
}
