#![forbid(unsafe_code)]

//! Nucleo do motor de armazenamento Omega.

mod bloom;
mod chunking;
mod crypto;
mod index;
mod packfile;
mod storage;
mod types;

pub use chunking::{Chunk, ChunkingConfig, split_content, stream_content};
pub use crypto::{
    AccountMasterKey, CryptoError, content_id, decrypt_chunk, encrypted_content_id, encrypt_chunk,
};
pub use storage::{ChunkReference, Storage, StorageConfig, StorageError};
pub use types::{AccountId, BlockId};
