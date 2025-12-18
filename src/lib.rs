#[cfg(feature = "core")]
mod core;
#[cfg(feature = "vault")]
pub use crate::core::Vault;
#[cfg(feature = "vault")]
pub use crate::core::VaultEntry;
mod error {
    #[derive(Debug, Clone)]
    pub enum VaultError {
        EncryptionError(String),
        WrongPasswordError,
        DeserializationError(String),
        IOError(String),
        UnExpectedError(String),
    }
    impl std::fmt::Display for VaultError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "{self:?}")
        }
    }
    impl std::error::Error for VaultError {}
    #[macro_export]
    macro_rules! encryption_error {
        ($result:expr) => {
            match $result {
                Ok(value) => value,
                Err(e) => return Err(VaultError::EncryptionError(e.to_string())),
            }
        };
    }
    #[macro_export]
    macro_rules! deserialization_error {
        ($result:expr) => {
            match $result {
                Ok(value) => value,
                Err(e) => return Err(VaultError::DeserializationError(e.to_string())),
            }
        };
    }
    #[macro_export]
    macro_rules! io_error {
        ($result:expr) => {
            match $result {
                Ok(value) => value,
                Err(e) => return Err(VaultError::IOError(e.to_string())),
            }
        };
    }
    #[macro_export]
    macro_rules! wrong_password_error {
        ($result:expr) => {
            match $result {
                Ok(value) => value,
                Err(e) => return Err(VaultError::WrongPasswordError),
            }
        };
    }
    #[macro_export]
    macro_rules! unexpected_error {
        ($result:expr) => {
            match $result {
                Ok(value) => value,
                Err(e) => return Err(VaultError::UnExpectedError(e.to_string())),
            }
        };
    }
}
#[macro_export]
macro_rules! join {
    ( $starting_dir: expr, $($sub_path:expr),* $(,)? ) => {
        $starting_dir
        $(
            .join($sub_path)
        )*
    };
}
