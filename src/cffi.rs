use crate::core::{Vault, VaultEntry};
use std::ffi::{CStr, CString, c_char};

macro_rules! c_str {
    ($s:expr) => {
        unsafe {
            match CStr::from_ptr($s).to_str() {
                Ok(s) => s,
                Err(_) => panic!("Invalid UTF-8 sequence"),
            }
        }
    };
}
macro_rules! option {
    ($s:expr) => {
        if $s.is_null() { None } else { Some($s) }
    };
}
macro_rules! Vault {
    ($s:expr) => {
        unsafe { &mut *($s as *mut Vault) }
    };
}

#[repr(C)]
pub struct VaultHandle;

#[repr(C)]
pub struct EntryHandle;

#[repr(C)]
pub struct EntryArray {
    pub entries: *mut EntryHandle,
    pub len: usize,
}

#[unsafe(no_mangle)]
pub extern "C" fn create_vault() -> *mut VaultHandle {
    Box::into_raw(Box::new(Vault::new())) as *mut VaultHandle
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn free_vault(vault: *mut VaultHandle) {
    if !vault.is_null() {
        drop(Box::from_raw(vault as *mut Vault));
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn add_entry(
    vault: *mut VaultHandle,
    title: *const c_char,
    url: *const c_char,
    username: *const c_char,
    password: *const c_char,
) -> *mut VaultHandle {
    if vault.is_null() {
        return std::ptr::null_mut();
    }
    let vault = unsafe { &mut *(vault as *mut Vault) };
    let title = option!(title).map(|s| c_str!(s));
    let url = option!(url).map(|s| c_str!(s));
    let username = c_str!(username);
    let password = c_str!(password);
    vault.add_entry(title, url, username, password);
    (vault as *mut Vault) as *mut VaultHandle
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn save_vault(
    vault: *mut VaultHandle,
    path: *const c_char,
    master_password: *const c_char,
) -> i32 {
    if vault.is_null() {
        return -1;
    }
    let vault = Vault!(vault);
    let path = c_str!(path);
    let master_password = c_str!(master_password);
    if let Err(e) = vault.clone().save_to_file(path, master_password) {
        eprintln!("{e}");
        return -1;
    }
    0
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn load_vault(
    path: *const c_char,
    master_password: *const c_char,
) -> *mut VaultHandle {
    let path = c_str!(path);
    let master_password = c_str!(master_password);
    match Vault::load_from_file(path, master_password) {
        Ok(vault) => Box::into_raw(Box::new(vault)) as *mut VaultHandle,
        Err(e) => {
            eprintln!("{e}");
            std::ptr::null_mut()
        }
    }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn get_entry_by_title(
    vault: *mut VaultHandle,
    title: *const c_char,
) -> *mut EntryHandle {
    let title = c_str!(title);
    let vault = Vault!(vault);
    let entries = vault.get_entry_by_title(title).into_boxed_slice();
    Box::into_raw(entries) as *mut EntryHandle
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn get_entry_by_url(
    vault: *mut VaultHandle,
    url: *const c_char,
) -> *mut EntryHandle {
    let url = c_str!(url);
    let vault = Vault!(vault);
    let entries = vault.get_entry_by_url(url).into_boxed_slice();
    Box::into_raw(entries) as *mut EntryHandle
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn get_entry_by_username(
    vault: *mut VaultHandle,
    username: *const c_char,
) -> *mut EntryHandle {
    let username = c_str!(username);
    let vault = Vault!(vault);
    let entries = vault.get_entry_by_username(username).into_boxed_slice();
    Box::into_raw(entries) as *mut EntryHandle
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn get_entry_by_password(
    vault: *mut VaultHandle,
    password: *const c_char,
) -> *mut EntryHandle {
    let password = c_str!(password);
    let vault = Vault!(vault);
    let entries = vault.get_entry_by_password(password).into_boxed_slice();
    Box::into_raw(entries) as *mut EntryHandle
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn generate_secure_password() -> *mut c_char {
    let password = Vault::generate_secure_password();
    CString::new(password).unwrap().into_raw()
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn free_entry_array(entry_array: *mut EntryArray) {
    unsafe {
        if !entry_array.is_null() {
            let entry_array = &mut *(entry_array as *mut EntryArray);
            if !entry_array.entries.is_null() {
                let entries = Box::from_raw(entry_array.entries as *mut Vec<VaultEntry>);
                drop(entries);
            }
            let entry_array = Box::from_raw(entry_array as *mut EntryArray);
            let entries = Box::from_raw(entry_array.entries as *mut Vec<VaultEntry>);
            drop(entries);
            drop(entry_array);
        }
    }
}
