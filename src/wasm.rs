use std::cell::RefCell;

use wasm_bindgen::prelude::*;

thread_local! {
    static VAULT:RefCell<Option<Box<dyn crate::Vault>>> = RefCell::new(None);
}
type Result<T> = std::result::Result<T, JsError>;
#[wasm_bindgen]
pub fn generate_secure_password() -> String {
    crate::generate_secure_password()
}

#[wasm_bindgen(js_name = initVault)]
pub async fn init_vault() -> Result<()> {
    assert!(
        VAULT.with(|v| v.borrow().is_none()),
        "Vault already initialized"
    );
    let vault = crate::init_vault().await.map_err(JsError::from)?;
    VAULT.set(Some(vault));
    Ok(())
}
#[wasm_bindgen]
pub async fn get_accounts() -> Result<JsValue> {}
