#![forbid(unsafe_code)]

//! Nucleo do motor de armazenamento Omega.

mod index;
mod packfile;
mod storage;
mod types;

pub use storage::{Storage, StorageConfig, StorageError};
pub use types::{AccountId, BlockId};
