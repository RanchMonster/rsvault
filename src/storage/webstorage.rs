use std::str::FromStr;

use super::SearchQuery;
use crate::{Account, AccountId, Password, Tag, Vault, storage::VaultError};
use async_trait::async_trait;
use base64::Engine;
use idb::{Database, DatabaseEvent, Factory, IndexParams, KeyPath, ObjectStoreParams, Query};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use wasm_bindgen::prelude::*;

/// The current version of the web vault schema (incremented as the schema changes)
const SCHEMA_VERSION: u32 = 1;
const DB_NAME: &str = "rsvault";
pub struct WebVault(Database);

impl WebVault {
    pub async fn init() -> Result<Self, idb::Error> {
        let factory = Factory::new()?;
        let mut open_request = factory.open(DB_NAME, Some(1))?;
        open_request.on_upgrade_needed(|event| {
            let db = event.database().unwrap();

            let mut account_params = ObjectStoreParams::new();
            account_params.key_path(Some(KeyPath::new_single("id")));
            let accounts = db.create_object_store("accounts", account_params).unwrap();

            let mut username_idx = IndexParams::new();
            username_idx.unique(false);
            accounts
                .create_index(
                    "username",
                    KeyPath::new_single("username"),
                    Some(username_idx),
                )
                .unwrap();

            let mut url_idx = IndexParams::new();
            url_idx.unique(false);
            accounts
                .create_index("url", KeyPath::new_single("url"), Some(url_idx))
                .unwrap();

            let mut title_idx = IndexParams::new();
            title_idx.unique(false);
            accounts
                .create_index("title", KeyPath::new_single("title"), Some(title_idx))
                .unwrap();

            let mut tag_params = ObjectStoreParams::new();
            tag_params.auto_increment(true);
            let tags = db.create_object_store("tags", tag_params).unwrap();

            let mut account_id_idx = IndexParams::new();
            account_id_idx.unique(false);
            tags.create_index(
                "account_id",
                KeyPath::new_single("account_id"),
                Some(account_id_idx),
            )
            .unwrap();

            let mut name_idx = IndexParams::new();
            name_idx.unique(false);
            tags.create_index("name", KeyPath::new_single("name"), Some(name_idx))
                .unwrap();
        });

        let db = open_request.await?;
        Ok(Self(db))
    }
}

#[derive(Serialize, Deserialize)]
struct JsAccount {
    id: String,
    username: String,
    url: Option<String>,
    password: String,
    title: Option<String>,
    tags: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct JsTag {
    account_id: String,
    name: String,
}

fn to_account(value: JsValue) -> Result<Account, VaultError> {
    let js_account: JsAccount = serde_wasm_bindgen::from_value(value)?;
    let id = AccountId::from_str(&js_account.id)?;
    let password_bytes = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        &js_account.password,
    )?;
    let password = Password(password_bytes);
    let tags = js_account.tags.into_iter().map(Tag).collect::<Vec<_>>();
    Ok(Account {
        id,
        username: js_account.username,
        url: js_account.url,
        password,
        title: js_account.title,
        tags,
    })
}

fn account_to_js_value(account: &Account) -> JsValue {
    let js_account = JsAccount {
        id: account.id.to_string(),
        username: account.username.clone(),
        url: account.url.clone(),
        password: account.password.as_b64(),
        title: account.title.clone(),
        tags: account.tags.iter().map(|t| t.0.clone()).collect(),
    };
    serde_wasm_bindgen::to_value(&js_account).expect("failed to serialize account")
}

// This is safe because in the web build of this application the database is only accessed from a
// single thread.
unsafe impl Send for WebVault {}
unsafe impl Sync for WebVault {}

async fn get_all_tags_js(db: &Database) -> Result<Vec<JsTag>, VaultError> {
    use idb::TransactionMode::ReadOnly;
    let transaction = db.transaction(&["tags"], ReadOnly)?;
    let store = transaction.object_store("tags")?;
    let results = store.get_all(None, None)?.await?;
    transaction.await?;
    Ok(results
        .into_iter()
        .filter_map(|v| serde_wasm_bindgen::from_value::<JsTag>(v).ok())
        .collect())
}

async fn put_tag_js(db: &Database, js_tag: &JsTag) -> Result<(), VaultError> {
    use idb::TransactionMode::ReadWrite;
    let transaction = db.transaction(&["tags"], ReadWrite)?;
    let store = transaction.object_store("tags")?;
    let value = serde_wasm_bindgen::to_value(js_tag)?;
    store.put(&value, None)?.await?;
    transaction.await?;
    Ok(())
}

async fn get_js_account(db: &Database, id: &str) -> Result<Option<Account>, VaultError> {
    use idb::TransactionMode::ReadOnly;
    let transaction = db.transaction(&["accounts"], ReadOnly)?;
    let store = transaction.object_store("accounts")?;
    let query = Query::from(JsValue::from_str(id));
    let result = store.get(query)?.await?;
    transaction.await?;
    match result {
        Some(v) => Ok(Some(to_account(v)?)),
        None => Ok(None),
    }
}

#[async_trait(?Send)]
impl Vault for WebVault {
    async fn get_accounts(&self) -> Vec<Account> {
        use idb::TransactionMode::ReadOnly;
        let transaction = self
            .0
            .transaction(&["accounts"], ReadOnly)
            .expect("failed to open transaction into database for accounts");
        let store = transaction
            .object_store("accounts")
            .expect("failed to get accounts object store");
        let accounts = store
            .get_all(None, None)
            .expect("failed to get all accounts")
            .await
            .expect("failed to await accounts");
        transaction.await.expect("failed to await transaction");
        #[cfg(debug_assertions)]
        let accounts = accounts.into_iter().map(|a| to_account(a).unwrap());
        #[cfg(not(debug_assertions))]
        let mut accounts = accounts.into_iter().filter_map(|a| to_account(a).ok());
        accounts.collect()
    }

    async fn search_accounts(&self, query: &SearchQuery) -> Vec<Account> {
        let all_accounts = self.get_accounts().await;
        all_accounts
            .into_iter()
            .filter(|account| {
                if let Some(ref username) = query.username
                    && !account.username.contains(username)
                {
                    return false;
                }
                if let Some(ref url) = query.url
                    && account.url.as_deref() != Some(url)
                {
                    return false;
                }
                if let Some(ref title) = query.title
                    && account.title.as_deref() != Some(title)
                {
                    return false;
                }
                if let Some(ref tags) = query.tags {
                    for tag in tags {
                        if !account.tags.contains(tag) {
                            return false;
                        }
                    }
                }
                true
            })
            .collect()
    }

    async fn insert_account(
        &self,
        username: String,
        password: Password,
        url: Option<String>,
        title: Option<String>,
    ) -> AccountId {
        use idb::TransactionMode::ReadWrite;
        let id = AccountId(Uuid::now_v7());
        let account = Account {
            id: id.clone(),
            username,
            url,
            password,
            title,
            tags: Vec::new(),
        };
        let value = account_to_js_value(&account);
        let transaction = self
            .0
            .transaction(&["accounts"], ReadWrite)
            .expect("failed to open transaction");
        let store = transaction
            .object_store("accounts")
            .expect("failed to get accounts store");
        store
            .put(&value, None)
            .expect("failed to put account")
            .await
            .expect("failed to await put");
        transaction.await.expect("failed to await transaction");
        id
    }

    async fn tag_account(&mut self, id: AccountId, tag: Tag) -> Result<(), VaultError> {
        let js_tag = JsTag {
            account_id: id.to_string(),
            name: tag.0,
        };
        put_tag_js(&self.0, &js_tag).await
    }

    async fn get_tags(&self) -> Result<Vec<Tag>, VaultError> {
        let js_tags = get_all_tags_js(&self.0).await?;
        let mut tags: Vec<Tag> = js_tags.into_iter().map(|t| Tag(t.name)).collect();
        tags.sort_by(|a, b| a.0.cmp(&b.0));
        tags.dedup();
        Ok(tags)
    }

    async fn remove_account(&mut self, id: AccountId) -> Result<(), VaultError> {
        use idb::TransactionMode::ReadWrite;
        let id_str = id.to_string();

        // Remove all tags for this account via cursor
        let transaction = self.0.transaction(&["tags"], ReadWrite)?;
        let store = transaction.object_store("tags")?;
        let cursor = store.open_cursor(None, None)?.await?;
        if let Some(cursor) = cursor {
            let mut cursor = Some(cursor);
            loop {
                let current = cursor.as_ref().expect("cursor unexpectedly None");
                let value = current.value()?;
                if let Ok(js_tag) = serde_wasm_bindgen::from_value::<JsTag>(value)
                    && js_tag.account_id == id_str
                {
                    current.delete()?.await?;
                }
                let advance_req = current.advance(1)?;
                cursor = advance_req.await?;
                if cursor.is_none() {
                    break;
                }
            }
        }
        transaction.await?;

        // Remove the account
        let transaction = self.0.transaction(&["accounts"], ReadWrite)?;
        let store = transaction.object_store("accounts")?;
        let query = Query::from(JsValue::from_str(&id_str));
        store.delete(query)?.await?;
        transaction.await?;
        Ok(())
    }

    async fn remove_tag(&mut self, account_id: AccountId, tag: Tag) -> Result<(), VaultError> {
        use idb::TransactionMode::ReadWrite;
        let account_id_str = account_id.to_string();
        let tag_name = tag.0;
        let transaction = self.0.transaction(&["tags"], ReadWrite)?;
        let store = transaction.object_store("tags")?;
        let cursor = store.open_cursor(None, None)?.await?;
        if let Some(cursor) = cursor {
            let mut cursor = Some(cursor);
            loop {
                let current = cursor.as_ref().expect("cursor unexpectedly None");
                let value = current.value()?;
                if let Ok(js_tag) = serde_wasm_bindgen::from_value::<JsTag>(value)
                    && js_tag.account_id == account_id_str
                    && js_tag.name == tag_name
                {
                    current.delete()?.await?;
                    break;
                }
                let advance_req = current.advance(1)?;
                cursor = advance_req.await?;
                if cursor.is_none() {
                    break;
                }
            }
        }
        transaction.await?;
        Ok(())
    }

    async fn delete_tag(&mut self, tag: Tag) -> Result<(), VaultError> {
        use idb::TransactionMode::ReadWrite;
        let tag_name = tag.0;
        let transaction = self.0.transaction(&["tags"], ReadWrite)?;
        let store = transaction.object_store("tags")?;
        let cursor = store.open_cursor(None, None)?.await?;
        if let Some(cursor) = cursor {
            let mut cursor = Some(cursor);
            loop {
                let current = cursor.as_ref().expect("cursor unexpectedly None");
                let value = current.value()?;
                if let Ok(js_tag) = serde_wasm_bindgen::from_value::<JsTag>(value)
                    && js_tag.name == tag_name
                {
                    current.delete()?.await?;
                }
                let advance_req = current.advance(1)?;
                cursor = advance_req.await?;
                if cursor.is_none() {
                    break;
                }
            }
        }
        transaction.await?;
        Ok(())
    }

    async fn get_account(&self, id: AccountId) -> Result<Option<Account>, VaultError> {
        get_js_account(&self.0, &id.to_string()).await
    }
}
